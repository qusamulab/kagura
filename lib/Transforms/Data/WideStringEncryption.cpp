//===-- WideStringEncryption.cpp - Wide / UTF-16 / CFString encryption ----===//
//
// 4.2.1 / A.2: Extends string encryption coverage to five additional string
// types that the narrow-char StringEncryption pass misses:
//
//   1. Wide character arrays (wchar_t / char16_t / char32_t)
//      LLVM represents these as ConstantDataArray of i16 or i32.  Each
//      code-unit is XOR-encrypted with the same cyclic 8-byte key used by
//      the narrow pass; the XOR is applied to the low byte of each unit so
//      the encryption is always invertible regardless of unit width.
//
//   2. UTF-16 string literals in Windows / COM style
//      Identified by i16 ConstantDataArrays whose content is plausibly UCS-2
//      (all code units < 0xD800 or valid surrogate pairs).
//
//   3. ObjC / CoreFoundation CFStringRef literals
//      In Apple Mach-O IR, `@"literal"` NSString / CFString constants are
//      represented as a ConstantStruct in the __DATA,__cfstring section with
//      the following layout:
//
//        { i64 isa_ptr, i64 flags, i8* chars, i64 len }
//
//      We locate these structs, extract the chars pointer, and encrypt the
//      backing i8 array using the same XOR scheme.  A module constructor
//      decrypts all CFString backing buffers before ObjC code runs.
//
//   4. Swift string constant globals
//      swiftc emits string literals as private/internal [N x i8] globals
//      whose names are Swift-mangled (start with "$s" or contain ".str").
//      We detect these by name pattern and apply the same XOR + module-
//      constructor scheme.  A priority-(-1) ctor ensures decryption happens
//      before Swift runtime initialisation.
//
//   5. Kotlin Native string constant globals
//      kotlinc-native emits UTF-8 string literals as private/internal
//      [N x i8] globals with Kotlin-specific mangling or section hints
//      (names starting with "kfun:", ".kotlin_string_pool", or the
//      kotlinx/kotlin namespace patterns in Itanium-style mangling).
//      Same XOR + module-constructor scheme; priority 0.
//
// Pass key:   "kagura-wstr"
// CLI flag:   -kagura-wstr
//
// Lazy-decrypt guards (4.2.4 style) are applied to wchar/UTF-16 strings.
// CFString / Swift / Kotlin buffers are decrypted once in a module
// constructor to avoid patching the runtime's internal string tables.
//
//===----------------------------------------------------------------------===//

#include "StringPassSupport.h"
#include "kagura/Options.h"
#include "kagura/Passes/Data.h"
#include "kagura/Utils.h"

#include "llvm/ADT/STLFunctionalExtras.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"

#include <vector>

using namespace llvm;

namespace kagura {

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Returns true if GV holds a wide-character array (i16 or i32 elements).
static bool isWideStringGlobal(const GlobalVariable &GV) {
  if (!GV.isConstant() || !GV.hasInitializer())
    return false;
  if (GV.getName().starts_with("kagura_") || GV.getName().starts_with("llvm.") ||
      GV.getName().starts_with("$kagura_"))
    return false;
  auto *CDA = dyn_cast<ConstantDataArray>(GV.getInitializer());
  if (!CDA)
    return false;
  Type *ElemTy = CDA->getType()->getElementType();
  if (!ElemTy->isIntegerTy(16) && !ElemTy->isIntegerTy(32))
    return false;
  // Must have at least one non-null element (skip empty / null-only arrays).
  bool HasNonNull = false;
  for (unsigned I = 0; I < CDA->getNumElements(); ++I) {
    if (CDA->getElementAsInteger(I) != 0) {
      HasNonNull = true;
      break;
    }
  }
  return HasNonNull;
}

/// Returns true if GV is byte-string storage of the kind the Swift and Kotlin
/// compilers emit: a private/internal constant [N x i8] that kagura did not
/// generate. The name decides which language it belongs to.
static bool isRuntimeStringStorage(const GlobalVariable &GV) {
  if (!GV.isConstant() || !GV.hasInitializer() || !GV.hasLocalLinkage())
    return false;
  if (GV.getName().starts_with("kagura_") || GV.getName().starts_with("llvm."))
    return false;
  auto *CDA = dyn_cast<ConstantDataArray>(GV.getInitializer());
  return CDA && CDA->isString() && CDA->getAsString().size() >= 2;
}

/// Returns true if GV looks like a Swift string literal constant emitted by
/// swiftc.  Swift mangles globals with a "$s" prefix; string storage globals
/// additionally carry ".str" or "Ss" (Swift.String) in their name.  We accept
/// any private/internal [N x i8] global whose name starts with "$s" to catch
/// the full range of Swift-generated string constants.
static bool isSwiftStringGlobal(const GlobalVariable &GV) {
  if (!isRuntimeStringStorage(GV))
    return false;
  StringRef N = GV.getName();
  // swiftc also emits un-mangled ".str" helper globals in some IR modes.
  return N.starts_with("$s") || (N.contains(".str") && N.starts_with("_"));
}

/// Returns true if GV looks like a Kotlin Native string constant.
/// kotlinc-native emits UTF-8 string storage as private [N x i8] globals.
/// Identifiable patterns:
///   - name starts with "kfun:" (Kotlin function-qualified name)
///   - name starts with ".kotlin" (Kotlin internal section marker)
///   - name contains "_kotlin_" (Kotlin stdlib symbol)
///   - Itanium-mangled names containing "kotlin" namespace (N6kotlin)
static bool isKotlinStringGlobal(const GlobalVariable &GV) {
  if (!isRuntimeStringStorage(GV))
    return false;
  StringRef N = GV.getName();
  return N.starts_with("kfun:") || N.starts_with(".kotlin") ||
         N.contains("_kotlin_") || N.contains("N6kotlin");
}

/// Returns true if GV is a CFString struct (Apple __cfstring section).
static bool isCFStringGlobal(const GlobalVariable &GV) {
  if (!GV.hasSection())
    return false;
  StringRef Sec = GV.getSection();
  return Sec.contains("__cfstring") || Sec.contains("cfstring");
}

/// Extract the backing byte string from a CFString struct global.
/// Returns nullptr if the layout is not recognised.
static GlobalVariable *extractCFStringChars(const GlobalVariable &CFGV) {
  auto *CS = CFGV.hasInitializer()
                 ? dyn_cast<ConstantStruct>(CFGV.getInitializer())
                 : nullptr;
  if (!CS || CS->getNumOperands() < 3)
    return nullptr;
  // Field 2 is the chars pointer.
  auto *Chars = dyn_cast<GlobalVariable>(CS->getOperand(2)->stripPointerCasts());
  if (!Chars || !Chars->hasInitializer())
    return nullptr;
  auto *CDA = dyn_cast<ConstantDataArray>(Chars->getInitializer());
  return CDA && CDA->isString() ? Chars : nullptr;
}

// ---------------------------------------------------------------------------
// Wide-string XOR encryption
// ---------------------------------------------------------------------------

/// Build a decryption function for a wide-string global.
/// void kagura_wdecrypt_<suffix>(void):
///   for i in [0, N): EncGV[i] ^= Key[i%8]
static Function *buildWideDecryptStub(Module &M, GlobalVariable *EncGV,
                                       unsigned N, unsigned ElemBits,
                                       const XorStringKey &Key,
                                       StringRef Suffix) {
  LLVMContext &Ctx = M.getContext();
  auto *VoidTy  = Type::getVoidTy(Ctx);
  auto *Int64Ty = Type::getInt64Ty(Ctx);
  auto *ElemTy  = Type::getIntNTy(Ctx, ElemBits);
  auto *ArrTy   = cast<ArrayType>(EncGV->getValueType());

  auto *Int8Ty   = Type::getInt8Ty(Ctx);
  auto *KeyGV    = createPrivateByteGlobal(M, Key.bytes(),
                                           ("kagura_wkey_" + Suffix).str());
  auto *KeyArrTy = KeyGV->getValueType();

  auto *FTy = FunctionType::get(VoidTy, false);
  auto *F   = Function::Create(FTy, Function::InternalLinkage,
                               "kagura_wdecrypt_" + Suffix, M);
  F->addFnAttr(Attribute::NoInline);
  F->addFnAttr(Attribute::NoUnwind);

  auto *Entry   = BasicBlock::Create(Ctx, "entry", F);
  auto *Loop    = BasicBlock::Create(Ctx, "loop",  F);
  auto *Body    = BasicBlock::Create(Ctx, "body",  F);
  auto *Exit    = BasicBlock::Create(Ctx, "exit",  F);

  IRBuilder<> B(Entry);
  auto *IdxAlloc = B.CreateAlloca(Int64Ty, nullptr, "idx");
  B.CreateStore(ConstantInt::get(Int64Ty, 0), IdxAlloc);
  B.CreateBr(Loop);

  B.SetInsertPoint(Loop);
  auto *Idx     = B.CreateLoad(Int64Ty, IdxAlloc, "i");
  auto *InRange = B.CreateICmpULT(Idx, ConstantInt::get(Int64Ty, N));
  B.CreateCondBr(InRange, Body, Exit);

  B.SetInsertPoint(Body);
  auto *KIdx  = B.CreateURem(
      Idx, ConstantInt::get(Int64Ty, XorStringKey::Length), "kidx");
  auto *KPtr  = B.CreateInBoundsGEP(KeyArrTy, KeyGV,
                                    {ConstantInt::get(Int64Ty, 0), KIdx});
  auto *KByte = B.CreateLoad(Int8Ty, KPtr, "kb");
  // Extend key byte to element width.
  auto *KExtended = ElemBits > 8 ? B.CreateZExt(KByte, ElemTy, "kext")
                                  : static_cast<Value *>(KByte);

  auto *EPtr  = B.CreateInBoundsGEP(ArrTy, EncGV,
                                    {ConstantInt::get(Int64Ty, 0), Idx});
  auto *EVal  = B.CreateLoad(ElemTy, EPtr, "ev");
  auto *Plain = B.CreateXor(EVal, KExtended, "plain");
  B.CreateStore(Plain, EPtr);

  auto *Next = B.CreateAdd(Idx, ConstantInt::get(Int64Ty, 1), "next");
  B.CreateStore(Next, IdxAlloc);
  B.CreateBr(Loop);

  B.SetInsertPoint(Exit);
  B.CreateRetVoid();

  return F;
}

/// Encrypt a wide-character array in place, XORing the low byte of each
/// element so the encryption is unambiguous for both i16 and i32, and arrange
/// for it to be decrypted at startup or on first use. Returns false, with the
/// module untouched, when GV cannot be protected.
static bool encryptWideGlobal(Module &M, GlobalVariable *GV, PRNG &RNG) {
  if (!stringUsersAllowProtection(*GV, "wstr"))
    return false;
  if (opt::StringAggressive ? !canProtectStringAtStartup(*GV)
                            : !hasOnlyGuardableUses(GV))
    return false;

  auto *CDA    = cast<ConstantDataArray>(GV->getInitializer());
  auto *ArrTy  = CDA->getType();
  auto *ElemTy = ArrTy->getElementType();
  unsigned N   = CDA->getNumElements();

  const XorStringKey Key(RNG);
  std::vector<Constant *> EncElems;
  EncElems.reserve(N);
  for (unsigned I = 0; I < N; ++I)
    EncElems.push_back(ConstantInt::get(
        ElemTy, CDA->getElementAsInteger(I) ^ uint64_t(Key.byteFor(I))));

  std::string Suffix = std::to_string(RNG.next32());

  // GV must be mutable (not isConstant) for in-place runtime decryption.
  GV->setConstant(false);
  GV->setInitializer(ConstantArray::get(ArrTy, EncElems));

  // 4.2.4: per-string flag
  GlobalVariable *FlagGV =
      opt::StringAggressive ? nullptr
                            : createLazyFlag(M, "kagura_wflag_" + Suffix);
  Function *Stub = buildWideDecryptStub(
      M, GV, N, ElemTy->getIntegerBitWidth(), Key, Suffix);
  if (FlagGV)
    emitStringGuards(GV, FlagGV, Stub, "wlazy");
  else
    appendKaguraCtor(M, Stub, CtorPriority::RuntimeString);
  return true;
}

// ---------------------------------------------------------------------------
// CFString / Swift / Kotlin byte strings
// ---------------------------------------------------------------------------

/// XOR-encrypt a narrow (i8) string global in place and return its decrypt
/// stub. StubPrefix only affects how the stub is named.
static Function *encryptNarrowStringInPlace(Module &M, GlobalVariable &GV,
                                            PRNG &RNG, StringRef StubPrefix) {
  StringRef Raw = cast<ConstantDataArray>(GV.getInitializer())->getAsString();
  unsigned Len  = Raw.size();

  const XorStringKey Key(RNG);

  // Must become mutable: the stub decrypts the bytes where they lie.
  GV.setConstant(false);
  GV.setInitializer(buildByteArrayConstant(M.getContext(), Key.encrypt(Raw)));

  std::string Suffix = StubPrefix.str() + std::to_string(RNG.next32());
  return buildWideDecryptStub(M, &GV, Len, /*ElemBits=*/8, Key, Suffix);
}

/// Encrypt every byte string owned by one language runtime, and decrypt them
/// all from a single module constructor so the runtime's internal string
/// tables never need patching.
///
/// Select maps a module global to the byte string to encrypt, or nullptr.
/// Priority orders the constructor relative to the runtime it serves.
/// Returns whether anything was encrypted.
static bool
encryptRuntimeStrings(Module &M, PRNG &RNG,
                      function_ref<GlobalVariable *(GlobalVariable &)> Select,
                      StringRef StubPrefix, StringRef CtorName,
                      CtorPriority Priority) {
  SmallVector<Function *, 8> Stubs;
  for (auto &GV : M.globals()) {
    GlobalVariable *Str = Select(GV);
    if (Str && stringUsersAllowProtection(*Str, "wstr"))
      Stubs.push_back(encryptNarrowStringInPlace(M, *Str, RNG, StubPrefix));
  }
  if (Stubs.empty())
    return false;

  auto *Ctor = createCtorFunction(M, CtorName);
  Ctor->addFnAttr(Attribute::NoInline);
  Ctor->addFnAttr(Attribute::NoUnwind);
  IRBuilder<> B(&Ctor->getEntryBlock());
  for (auto *Stub : Stubs)
    B.CreateCall(Stub);
  B.CreateRetVoid();

  appendKaguraCtor(M, Ctor, Priority);
  return true;
}

// ---------------------------------------------------------------------------
// Pass entry point
// ---------------------------------------------------------------------------

PreservedAnalyses WideStringEncryptionPass::run(Module &M,
                                                 ModuleAnalysisManager &) {
  // No `if (!opt::WSTR) return` here: whether this pass runs is decided when
  // the pipeline is built (Plugin.cpp), and `opt -passes=kagura-wstr` never
  // sets the flag — so re-checking it made that entry point a silent no-op.
  // See the note on shouldObfuscate() in Utils.h.

  auto RNG = getModulePRNG(M, "WideStringEncryption");
  bool Changed = false;

  // Wide strings (i16 / i32 ConstantDataArray). Snapshot them first: each
  // rewrite adds globals of its own.
  SmallVector<GlobalVariable *, 32> WideTargets;
  for (auto &GV : M.globals())
    if (isWideStringGlobal(GV))
      WideTargets.push_back(&GV);
  for (auto *GV : WideTargets)
    Changed |= encryptWideGlobal(M, GV, RNG);

  // CFString backing buffers (Apple __cfstring section), before user
  // constructors and the ObjC runtime.
  Changed |= encryptRuntimeStrings(
      M, RNG,
      [](GlobalVariable &GV) {
        return isCFStringGlobal(GV) ? extractCFStringChars(GV) : nullptr;
      },
      "cf_", "kagura_cfstr_decrypt_ctor", CtorPriority::RuntimeString);

  // Swift string constants, before Swift runtime initialisation.
  Changed |= encryptRuntimeStrings(
      M, RNG,
      [](GlobalVariable &GV) {
        return isSwiftStringGlobal(GV) ? &GV : nullptr;
      },
      "swift_", "kagura_swift_string_decrypt_ctor", CtorPriority::SwiftString);

  // Kotlin Native string constants.
  Changed |= encryptRuntimeStrings(
      M, RNG,
      [](GlobalVariable &GV) {
        return isKotlinStringGlobal(GV) ? &GV : nullptr;
      },
      "kotlin_", "kagura_kotlin_string_decrypt_ctor",
      CtorPriority::RuntimeString);

  return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
}

} // namespace kagura
