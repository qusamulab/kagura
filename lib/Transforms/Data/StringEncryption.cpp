//===-- StringEncryption.cpp - Compile-time string encryption -------------===//
//
// For every GlobalVariable that is a string constant referenced from a
// function, this pass:
//   1. Encrypts the bytes with XOR using a per-string random key.
//   2. Replaces the global with an encrypted version.
//   3. Injects a runtime decryption stub that decrypts on first use.
//
// 4.2.4: Lazy decryption — each string is guarded by a private i8 flag.
//   The decryption stub is only executed the first time the string is
//   accessed at runtime:
//
//     if (!kagura_flag_<suffix>) {
//       kagura_decrypt_<suffix>();
//       kagura_flag_<suffix> = 1;
//     }
//
// 4.2.12: API key / network endpoint protection — the pass also encrypts
//   longer string globals that are skipped by collectStringGlobals() due
//   to heuristics (format specifiers, length thresholds).  URL/key-like
//   strings are opt-in via the "kagura_apikey" annotation or automatically
//   detected when the string starts with "https://", "http://", "Bearer ",
//   "sk-", or "AIza" (common API key prefixes).
//
// The decryption stub itself is later obfuscated by the other passes.
//
//===----------------------------------------------------------------------===//

#include "StringPassSupport.h"
#include "kagura/Options.h"
#include "kagura/Passes/Data.h"
#include "kagura/Utils.h"

#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"

#include <vector>

using namespace llvm;

namespace kagura {

// Build an LLVM function that decrypts Encrypted in-place using key Key.
// uint8_t Key[KeyLen] is XOR'd over the buffer cyclically.
// The generated function signature: void kagura_decrypt_<suffix>(void)
// It is marked NoInline so other passes can still obfuscate it independently.
static Function *buildDecryptStub(Module &M, GlobalVariable *Encrypted,
                                   ArrayRef<uint8_t> Key, StringRef Suffix,
                                   bool Scoped = false) {
  LLVMContext &Ctx = M.getContext();
  IRBuilder<> B(Ctx);

  auto *VoidTy  = Type::getVoidTy(Ctx);
  auto *Int8Ty  = Type::getInt8Ty(Ctx);
  auto *Int64Ty = Type::getInt64Ty(Ctx);

  // void kagura_decrypt_<suffix>()
  auto *FTy = Scoped
      ? FunctionType::get(VoidTy, {PointerType::getUnqual(Ctx)}, false)
      : FunctionType::get(VoidTy, false);
  auto *F   = Function::Create(FTy, Function::InternalLinkage,
                               "kagura_decrypt_" + Suffix, M);
  F->addFnAttr(Attribute::NoInline);
  F->addFnAttr(Attribute::NoUnwind);

  auto *KeyGV =
      createPrivateByteGlobal(M, Key, ("kagura_key_" + Suffix).str());
  auto *KeyArrTy = KeyGV->getValueType();

  auto *Entry    = BasicBlock::Create(Ctx, "entry", F);
  auto *Loop     = BasicBlock::Create(Ctx, "loop", F);
  auto *Exit     = BasicBlock::Create(Ctx, "exit", F);
  auto *LoopBody = BasicBlock::Create(Ctx, "body", F);

  // Get the encrypted buffer length
  auto *EncTy   = cast<ArrayType>(Encrypted->getValueType());
  uint64_t Len  = EncTy->getNumElements();
  uint64_t KLen = Key.size();

  // entry: idx = 0; br loop_header
  B.SetInsertPoint(Entry);
  auto *IdxAlloc = B.CreateAlloca(Int64Ty, nullptr, "idx");
  B.CreateStore(ConstantInt::get(Int64Ty, 0), IdxAlloc);
  B.CreateBr(Loop);

  // loop_header: if idx < Len goto body else goto exit
  B.SetInsertPoint(Loop);
  auto *Idx      = B.CreateLoad(Int64Ty, IdxAlloc, "i");
  auto *InBounds = B.CreateICmpULT(Idx, ConstantInt::get(Int64Ty, Len));
  B.CreateCondBr(InBounds, LoopBody, Exit);

  B.SetInsertPoint(LoopBody);
  // key index = idx % KLen  (use i64 throughout, GEP accepts i64)
  auto *KIdxFull = B.CreateURem(Idx, ConstantInt::get(Int64Ty, KLen), "kidx");

  // Load key byte: KeyGV[0][kidx]
  auto *KPtr  = B.CreateInBoundsGEP(KeyArrTy, KeyGV,
                                     {ConstantInt::get(Int64Ty, 0), KIdxFull});
  auto *KByte = B.CreateLoad(Int8Ty, KPtr, "kb");

  // Load encrypted byte: Encrypted[0][idx]
  auto *EPtr  = B.CreateInBoundsGEP(EncTy, Encrypted,
                                     {ConstantInt::get(Int64Ty, 0), Idx});
  auto *EByte = B.CreateLoad(Int8Ty, EPtr, "eb");

  // XOR and store back
  auto *Plain = B.CreateXor(EByte, KByte, "plain");
  Value *OutPtr = Scoped
      ? B.CreateInBoundsGEP(Int8Ty, F->getArg(0), Idx) : EPtr;
  B.CreateStore(Plain, OutPtr);

  // idx++; br loop_header
  auto *Next = B.CreateAdd(Idx, ConstantInt::get(Int64Ty, 1), "next");
  B.CreateStore(Next, IdxAlloc);
  B.CreateBr(Loop);

  // exit block
  B.SetInsertPoint(Exit);
  B.CreateRetVoid();

  return F;
}

// ---- 4.2.12: API key / network endpoint detection -------------------------

/// Returns true if Raw looks like a network endpoint, bearer token, or API key
/// that should be force-encrypted regardless of the collectStringGlobals()
/// heuristics (e.g., even if it contains '%' or is otherwise filtered).
static bool looksLikeApiKey(StringRef Raw) {
  // Common URL schemes
  if (Raw.starts_with("https://") || Raw.starts_with("http://"))
    return true;
  // Common API key prefixes
  if (Raw.starts_with("Bearer ") || Raw.starts_with("Authorization:"))
    return true;
  if (Raw.starts_with("sk-"))          // OpenAI / Stripe style keys
    return true;
  if (Raw.starts_with("AIza"))         // Google API keys
    return true;
  if (Raw.starts_with("AAAA") && Raw.size() >= 40) // Firebase / FCM tokens
    return true;
  return false;
}

/// Collect string globals that should be encrypted by the STR pass.
/// Extends collectStringGlobals() to also capture API key / URL globals.
static std::vector<GlobalVariable *> collectEncryptionTargets(Module &M) {
  // Standard collection (strips format strings etc.)
  auto Result = kagura::collectStringGlobals(M);
  if (opt::StringAggressive)
    return Result;

  // 4.2.12: Additionally scan for API key / URL-like strings that were
  // rejected by the standard heuristics (e.g. contain '%' from URL encoding).
  for (auto &GV : M.globals()) {
    if (!GV.isConstant() || !GV.hasInitializer())
      continue;
    if (GV.getName().starts_with("kagura_"))
      continue;
    auto *CDA = dyn_cast<ConstantDataArray>(GV.getInitializer());
    if (!CDA || !CDA->isString())
      continue;
    StringRef S = CDA->getAsString();
    if (S.size() < 8)
      continue;
    if (!looksLikeApiKey(S))
      continue;
    // Avoid duplicates with the standard list
    if (!llvm::is_contained(Result, &GV))
      Result.push_back(&GV);
  }
  return Result;
}

// ---- Per-string rewrite ----------------------------------------------------

/// Encrypt GV and redirect its uses to decrypted storage. Returns false, with
/// the module untouched, when GV cannot be protected.
static bool encryptStringGlobal(Module &M, GlobalVariable *GV, PRNG &RNG) {
  if (!stringUsersAllowProtection(*GV, "str"))
    return false;
  const StringPlacement Placement = selectStringPlacement(GV);
  if (Placement == StringPlacement::Unsupported)
    return false;
  auto *CDA = dyn_cast<ConstantDataArray>(GV->getInitializer());
  if (!CDA)
    return false;

  const XorStringKey Key(RNG);
  std::string Suffix = std::to_string(RNG.next32());
  // Only a scoped buffer is decrypted out of place; otherwise the stub
  // decrypts the bytes where they lie.
  const bool Scoped = Placement == StringPlacement::Scoped;
  auto *EncGV =
      createPrivateByteGlobal(M, Key.encrypt(CDA->getRawDataValues()),
                              "kagura_enc_" + Suffix, /*IsConstant=*/Scoped);
  EncGV->setAlignment(GV->getAlign());

  if (Scoped) {
    auto *Stub =
        buildDecryptStub(M, EncGV, Key.bytes(), Suffix, /*Scoped=*/true);
    emitScopedStringUses(GV, Stub);
    GV->removeDeadConstantUsers();
    GV->eraseFromParent();
    return true;
  }

  if (Placement == StringPlacement::Startup) {
    // Preserve static aggregate pointers and PHI operands by redirecting all
    // uses to stable writable storage, decrypted before application ctors.
    auto *Stub = buildDecryptStub(M, EncGV, Key.bytes(), Suffix);
    appendKaguraCtor(M, Stub, CtorPriority::RuntimeString);
  } else {
    // 4.2.4: Per-string decrypted flag.
    auto *FlagGV = createLazyFlag(M, "kagura_flag_" + Suffix);
    auto *Stub = buildDecryptStub(M, EncGV, Key.bytes(), Suffix);
    emitStringGuards(GV, FlagGV, Stub, "lazy");
  }
  // Replacing the base preserves every ConstantExpr GEP/cast and offset.
  GV->replaceAllUsesWith(EncGV);
  GV->eraseFromParent();
  return true;
}

// ---- Pass entry point ------------------------------------------------------

PreservedAnalyses StringEncryptionPass::run(Module &M,
                                             ModuleAnalysisManager &) {
  auto Strings = collectEncryptionTargets(M);
  if (Strings.empty())
    return PreservedAnalyses::all();

  auto RNG = getModulePRNG(M, "StringEncryption");
  bool Changed = false;
  for (auto *GV : Strings)
    Changed |= encryptStringGlobal(M, GV, RNG);

  return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
}

} // namespace kagura
