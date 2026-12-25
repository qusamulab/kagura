//===-- StringSplit.cpp - String literal fragmenter pass ------------------===//
//
// Splits long string literals into N smaller fragments stored in separate
// private globals, then injects a per-string assembler stub that
// concatenates them at runtime on first access.
//
// Motivation
// ----------
// `kagura-str` XOR-encrypts strings, defeating `strings -n 4` for the literal
// itself.  But static analyzers can still discover the encrypted-blob global
// at a single contiguous offset.  String-split breaks that observation:
//
//   - The plaintext (or kagura-str-encrypted ciphertext) never lives as a
//     contiguous span in .rodata.  Each fragment is at most `MaxFragLen`
//     bytes (default 8).
//   - Fragments are stored in *separate* globals with randomized names, so
//     a memory map showing "this region holds the encrypted secret" no
//     longer applies.
//   - The runtime concatenation stub runs **once** per string on first
//     access — same lazy-init pattern as `kagura-str`, so cost is
//     amortized.
//
// Compose with `kagura-str` (string-split runs AFTER it) for maximal effect:
// each fragment is itself XOR-encrypted, and the resulting binary has
// neither a contiguous plaintext nor a contiguous ciphertext for the
// original string.
//
// Eligibility
// -----------
// A `GlobalVariable` is eligible when:
//   - private linkage, constant, initialized with a `ConstantDataArray` of i8
//   - length >= `MinSplitLen` (default 16 bytes — below this the split is
//     pointless and adds more overhead than benefit)
//   - not annotated `kagura_nosplit`
//   - name does not start with "kagura_" (own scaffolding)
//
// Transformation
// --------------
// For an eligible string of length N split into K fragments:
//
//   @str = private constant [N x i8] c"...secret data..."
//
// becomes:
//
//   @str.frag.0 = private constant [n0 x i8] c"...se"
//   @str.frag.1 = private constant [n1 x i8] c"cret "
//   @str.frag.2 = private constant [n2 x i8] c"dat"
//   @str.frag.3 = private constant [n3 x i8] c"a"
//   @str.recombined = global [N x i8] zeroinitializer
//   @str.flag       = global i8 0
//
//   void __kagura_strsplit_<suffix>() {
//     if (str.flag) return;
//     memcpy(str.recombined + 0,  str.frag.0, n0);
//     memcpy(str.recombined + n0, str.frag.1, n1);
//     ...
//     str.flag = 1;
//   }
//
// Every use of @str is rewritten to call the init stub then load
// @str.recombined.  The fragments are randomly ordered in memory (the
// generated stub still concatenates in the original order — so
// observation order on disk reveals nothing).
//
//===----------------------------------------------------------------------===//

#include "kagura/Passes/Data.h"
#include "kagura/Utils.h"

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"

#include <algorithm>
#include <string>
#include <vector>

using namespace llvm;

namespace kagura {

namespace {
constexpr uint32_t kMinSplitLen = 16;   // bytes
constexpr uint32_t kMaxFragLen  = 8;    // bytes per fragment
constexpr uint32_t kMinFragLen  = 1;
} // namespace

// Build the per-string init stub that memcpy's each fragment into the
// recombined buffer and sets the flag.
static Function *buildSplitInit(Module &M,
                                ArrayRef<GlobalVariable *> Fragments,
                                ArrayRef<uint32_t> Offsets,
                                ArrayRef<uint32_t> Lengths,
                                GlobalVariable *Recombined,
                                GlobalVariable *Flag,
                                StringRef Suffix) {
  LLVMContext &Ctx = M.getContext();
  auto *VoidTy = Type::getVoidTy(Ctx);
  auto *Int8PtrTy = PointerType::getUnqual(Ctx);

  auto *FTy = FunctionType::get(VoidTy, false);
  auto *F = Function::Create(FTy, Function::InternalLinkage,
                             ("__kagura_strsplit_copy_" + Suffix).str(), M);
  F->addFnAttr(Attribute::NoInline);
  F->addFnAttr(Attribute::NoUnwind);

  auto *Entry = BasicBlock::Create(Ctx, "entry", F);
  IRBuilder<> B(Entry);
  for (size_t i = 0; i < Fragments.size(); ++i) {
    auto *DstPtr = B.CreateInBoundsGEP(
        cast<ArrayType>(Recombined->getValueType()),
        Recombined,
        {ConstantInt::get(Type::getInt32Ty(Ctx), 0),
         ConstantInt::get(Type::getInt32Ty(Ctx), Offsets[i])},
        "dst.ptr");
    auto *SrcPtr = B.CreateBitCast(Fragments[i], Int8PtrTy);
    B.CreateMemCpy(DstPtr, MaybeAlign(1), SrcPtr, MaybeAlign(1), Lengths[i]);
  }
  B.CreateRetVoid();

  auto *Guard = createCtorFunction(M, "__kagura_strsplit_" + Suffix);
  Guard->addFnAttr(Attribute::NoInline);
  Guard->addFnAttr(Attribute::NoUnwind);
  auto *Ret = IRBuilder<>(&Guard->getEntryBlock()).CreateRetVoid();
  emitLazyGuard(Ret, Flag, F, "split");
  return Guard;
}

/// Return GV's literal if it is eligible for splitting, or nullptr.
static ConstantDataArray *getSplittableLiteral(GlobalVariable *GV) {
  if (!GV->isConstant() || !GV->hasInitializer() ||
      !stringUsersAllowProtection(*GV, "string-split"))
    return nullptr;
  auto *Init = dyn_cast<ConstantDataArray>(GV->getInitializer());
  if (!Init || !Init->isString() || Init->getAsString().size() < kMinSplitLen)
    return nullptr;

  // Skip kagura's own scaffolding
  if (GV->getName().starts_with("kagura_") || GV->getName().contains(".frag."))
    return nullptr;

  if (!GV->hasLocalLinkage() || GV->hasSection() || GV->isThreadLocal() ||
      GV->getAddressSpace() != 0 || GV->isExternallyInitialized())
    return nullptr;
  return Init;
}

/// Collect the instructions that need an init call in front of them. Returns
/// false if GV has a use that cannot be guarded.
///
/// Every use is validated before the storage is replaced: partial rewrites
/// change pointer identity and can leave uninitialized recombined pointers in
/// PHIs.
static bool collectInitPoints(GlobalVariable *GV,
                              SmallVectorImpl<Instruction *> &InitPoints) {
  SmallVector<User *, 16> Worklist(GV->users());
  SmallPtrSet<User *, 16> Seen;
  SmallPtrSet<PHINode *, 8> Phis;
  while (!Worklist.empty()) {
    User *U = Worklist.pop_back_val();
    if (!Seen.insert(U).second)
      continue;
    if (isa<ConstantExpr>(U)) {
      Worklist.append(U->user_begin(), U->user_end());
      continue;
    }
    auto *I = dyn_cast<Instruction>(U);
    if (!I || hasExceptionHandling(*I->getFunction()))
      return false;
    if (auto *Phi = dyn_cast<PHINode>(I))
      Phis.insert(Phi);
    else
      InitPoints.push_back(I);
  }
  for (PHINode *Phi : Phis)
    for (unsigned N = 0; N < Phi->getNumIncomingValues(); ++N)
      if (Phi->getIncomingValue(N) == GV ||
          Seen.contains(dyn_cast<User>(Phi->getIncomingValue(N))))
        InitPoints.push_back(Phi->getIncomingBlock(N)->getTerminator());
  return !InitPoints.empty();
}

static bool processGlobal(Module &M, GlobalVariable *GV, PRNG &RNG,
                          uint32_t StringIdx) {
  ConstantDataArray *Init = getSplittableLiteral(GV);
  if (!Init)
    return false;
  SmallVector<Instruction *, 16> InitPoints;
  if (!collectInitPoints(GV, InitPoints))
    return false;
  StringRef Str = Init->getAsString();

  // Build random fragment lengths summing to Str.size()
  std::vector<uint32_t> Lengths;
  std::vector<uint32_t> Offsets;
  uint32_t Size = static_cast<uint32_t>(Str.size());
  for (uint32_t Off = 0; Off < Size; Off += Lengths.back()) {
    uint32_t MaxLen = std::min(Size - Off, kMaxFragLen);
    Offsets.push_back(Off);
    Lengths.push_back(
        static_cast<uint32_t>(RNG.nextRange(kMinFragLen, MaxLen + 1)));
  }

  auto *Int8Ty = Type::getInt8Ty(M.getContext());
  std::string Suffix = std::to_string(StringIdx);

  // Build fragment globals
  std::vector<GlobalVariable *> Fragments;
  Fragments.reserve(Lengths.size());
  for (size_t I = 0; I < Lengths.size(); ++I) {
    auto *FragGV = createPrivateByteGlobal(
        M, arrayRefFromStringRef(Str.substr(Offsets[I], Lengths[I])),
        "kagura_str_frag_" + Suffix + "_" + std::to_string(I));
    FragGV->setAlignment(Align(1));
    Fragments.push_back(FragGV);
  }

  // Build recombined zero-init global with the original element type
  auto *RecombinedTy = ArrayType::get(Int8Ty, Size);
  auto *Recombined = new GlobalVariable(
      M, RecombinedTy, false, GlobalValue::PrivateLinkage,
      ConstantAggregateZero::get(RecombinedTy),
      ("kagura_str_recombined_" + Suffix));
  Recombined->setAlignment(Align(1));

  // Build init flag
  auto *Flag = new GlobalVariable(
      M, Int8Ty, false, GlobalValue::PrivateLinkage,
      ConstantInt::get(Int8Ty, 0), ("kagura_str_flag_" + Suffix));

  // Build the init function
  Function *InitFn =
      buildSplitInit(M, Fragments, Offsets, Lengths, Recombined, Flag, Suffix);

  SmallPtrSet<Instruction *, 16> Guarded;
  for (Instruction *I : InitPoints)
    if (Guarded.insert(I).second) {
      invalidateMemoryEffects(*I->getFunction());
      IRBuilder<>(I).CreateCall(InitFn);
    }
  GV->replaceAllUsesWith(Recombined);
  GV->eraseFromParent();

  return true;
}

PreservedAnalyses StringSplitPass::run(Module &M, ModuleAnalysisManager &) {
  auto RNG = getModulePRNG(M, "StringSplit");
  bool Changed = false;
  uint32_t Idx = 0;

  // Snapshot globals — we'll add new ones inside the loop.
  SmallVector<GlobalVariable *, 16> Candidates;
  for (auto &G : M.globals()) {
    if (auto *GV = dyn_cast<GlobalVariable>(&G))
      Candidates.push_back(GV);
  }

  for (auto *GV : Candidates) {
    if (processGlobal(M, GV, RNG, Idx)) {
      ++Idx;
      Changed = true;
    }
  }

  return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
}

} // namespace kagura
