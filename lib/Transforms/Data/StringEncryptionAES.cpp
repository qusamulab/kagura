//===-- StringEncryptionAES.cpp - AES-128 CTR string encryption -----------===//
//
// For every GlobalVariable that is a string constant referenced from a
// function, this pass:
//   1. Encrypts the bytes with AES-128-CTR using a per-string random key+nonce.
//   2. Stores the encrypted blob, key, and nonce as module globals.
//   3. Replaces uses of the original global with a call to a per-string
//      decryption stub that calls kagura_aes128_ctr_decrypt() at runtime.
//
// Each literal has persistent backing storage. Decryption happens once, lazily
// by default or at startup in aggressive mode, preserving pointer lifetime and
// identity even when application code returns or captures a literal's address.
//
// Registered as: -kagura-str-aes
//
//===----------------------------------------------------------------------===//

#include "StringPassSupport.h"
#include "Support/AES128.h"
#include "kagura/Passes/Data.h"
#include "kagura/Utils.h"

#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"

#include <cstdint>
#include <vector>

using namespace llvm;

namespace kagura {

// ---- 4.2.13: Blob integrity check runtime declaration -------------------

/// Declare kagura_check_blob_integrity(const uint8_t *blob, uint32_t len,
///                                      uint32_t expected)
/// provided by runtime/core/blob_integrity.c.
static FunctionCallee getOrDeclareBlobIntegrity(Module &M) {
  LLVMContext &Ctx = M.getContext();
  auto *VoidTy  = Type::getVoidTy(Ctx);
  auto *PtrTy   = PointerType::getUnqual(Ctx);
  auto *Int32Ty = Type::getInt32Ty(Ctx);
  auto *FTy     = FunctionType::get(VoidTy, {PtrTy, Int32Ty, Int32Ty}, false);
  return M.getOrInsertFunction("kagura_check_blob_integrity", FTy);
}

// ---- AES decrypt runtime declaration -------------------------------------

/// Declare the runtime decryptor (mirrors runtime/core/aes.c):
///   void kagura_aes128_ctr_decrypt(const uint8_t *enc, uint32_t len,
///                                  const uint8_t key[16],
///                                  const uint8_t nonce[8], uint8_t *out);
static FunctionCallee getOrDeclareRuntimeDecrypt(Module &M) {
  LLVMContext &Ctx = M.getContext();
  auto *Int32Ty = Type::getInt32Ty(Ctx);
  auto *VoidTy  = Type::getVoidTy(Ctx);
  auto *PtrTy   = PointerType::getUnqual(Ctx);

  auto *FTy = FunctionType::get(VoidTy,
                                {PtrTy, Int32Ty, PtrTy, PtrTy, PtrTy},
                                /*isVarArg=*/false);
  return M.getOrInsertFunction("kagura_aes128_ctr_decrypt", FTy);
}

//===----------------------------------------------------------------------===//
// Per-string decryption stub
//===----------------------------------------------------------------------===//

static Function *buildAESDecryptStub(Module &M,
                                      GlobalVariable *EncGV,
                                      GlobalVariable *KeyGV,
                                      GlobalVariable *NonceGV,
                                      uint64_t Len,
                                      uint32_t BlobChecksum,
                                      StringRef Suffix,
                                      FunctionCallee RuntimeDecrypt,
                                      FunctionCallee BlobIntegrityCheck) {
  LLVMContext &Ctx = M.getContext();
  IRBuilder<> B(Ctx);

  auto *Int32Ty = Type::getInt32Ty(Ctx);
  auto *PtrTy   = PointerType::getUnqual(Ctx);

  // i8* kagura_aesdec_<suffix>(i8* out)
  auto *FTy = FunctionType::get(PtrTy, {PtrTy}, false);
  auto *F   = Function::Create(FTy, Function::InternalLinkage,
                               "kagura_aesdec_" + Suffix, M);
  F->addFnAttr(Attribute::NoInline);
  F->addFnAttr(Attribute::NoUnwind);
  F->getArg(0)->setName("out");

  auto *Entry = BasicBlock::Create(Ctx, "entry", F);
  B.SetInsertPoint(Entry);

  auto *EncPtr   = B.CreateBitCast(EncGV,  PtrTy, "enc");
  auto *KeyPtr   = B.CreateBitCast(KeyGV,  PtrTy, "key");
  auto *NoncePtr = B.CreateBitCast(NonceGV, PtrTy, "nonce");
  auto *OutPtr   = F->getArg(0);

  // 4.2.13: Verify blob integrity before decrypting.
  B.CreateCall(BlobIntegrityCheck,
               {EncPtr,
                ConstantInt::get(Int32Ty, static_cast<uint32_t>(Len)),
                ConstantInt::get(Int32Ty, BlobChecksum)});

  B.CreateCall(RuntimeDecrypt,
               {EncPtr,
                ConstantInt::get(Int32Ty, static_cast<uint32_t>(Len)),
                KeyPtr,
                NoncePtr,
                OutPtr});

  B.CreateRet(OutPtr);
  return F;
}

//===----------------------------------------------------------------------===//
// Per-string rewrite
//===----------------------------------------------------------------------===//

/// Give GV one persistent decrypted buffer. This preserves the literal's
/// lifetime and identity, including pointers returned or captured by
/// application code. The buffer is filled at startup or on first use.
static void emitPersistentBuffer(Module &M, GlobalVariable *GV, Function *Stub,
                                 StringPlacement Placement, StringRef Suffix) {
  auto *BufTy = ArrayType::get(
      Type::getInt8Ty(M.getContext()),
      cast<ConstantDataArray>(GV->getInitializer())->getRawDataValues().size());
  auto *OutGV = new GlobalVariable(
      M, BufTy, false, GlobalValue::PrivateLinkage,
      ConstantAggregateZero::get(BufTy), "kagura_aesbuf_" + Suffix);
  OutGV->setAlignment(GV->getAlign());

  auto *Init = createCtorFunction(M, "kagura_aesinit_" + Suffix);
  IRBuilder<> B(&Init->getEntryBlock());
  B.CreateCall(Stub, {OutGV});
  B.CreateRetVoid();

  if (Placement == StringPlacement::Startup) {
    appendKaguraCtor(M, Init, CtorPriority::RuntimeString);
  } else {
    auto *FlagGV = new GlobalVariable(
        M, B.getInt8Ty(), false, GlobalValue::PrivateLinkage, B.getInt8(0),
        "kagura_aesflag_" + Suffix);
    emitStringGuards(GV, FlagGV, Init, "aeslazy");
  }
  GV->replaceAllUsesWith(OutGV);
  GV->eraseFromParent();
}

/// Encrypt GV and redirect its uses to decrypted storage. Returns false, with
/// the module untouched, when GV cannot be protected.
static bool encryptStringGlobalAES(Module &M, GlobalVariable *GV, PRNG &RNG) {
  if (!stringUsersAllowProtection(*GV, "str") ||
      !stringUsersAllowProtection(*GV, "str-aes"))
    return false;
  const StringPlacement Placement = selectStringPlacement(GV);
  if (Placement == StringPlacement::Unsupported)
    return false;

  FunctionCallee RuntimeDecrypt = getOrDeclareRuntimeDecrypt(M);
  FunctionCallee BlobIntegrity = getOrDeclareBlobIntegrity(M);

  StringRef Raw =
      cast<ConstantDataArray>(GV->getInitializer())->getRawDataValues();

  // Generate random key (16 bytes) and nonce (8 bytes)
  uint8_t Key[16];
  uint8_t Nonce[8];
  fillRandomBytes(RNG, Key, sizeof(Key));
  fillRandomBytes(RNG, Nonce, sizeof(Nonce));

  // AES-128-CTR encrypt at compile time
  std::vector<uint8_t> Encrypted = aes::ctrCrypt(
      reinterpret_cast<const uint8_t *>(Raw.data()), Raw.size(), Key, Nonce);
  // 4.2.13: Compute FNV-1a-32 checksum over the encrypted blob.
  uint32_t BlobChecksum = fnv1a32(Encrypted);

  std::string Suffix = std::to_string(RNG.next32());
  auto *EncGV = createPrivateByteGlobal(M, Encrypted, "kagura_aesenc_" + Suffix);
  EncGV->setAlignment(GV->getAlign());
  auto *KeyGV = createPrivateByteGlobal(M, Key, "kagura_aeskey_" + Suffix);
  auto *NonceGV =
      createPrivateByteGlobal(M, Nonce, "kagura_aesnonce_" + Suffix);

  Function *Stub =
      buildAESDecryptStub(M, EncGV, KeyGV, NonceGV, Raw.size(), BlobChecksum,
                          Suffix, RuntimeDecrypt, BlobIntegrity);

  if (Placement == StringPlacement::Scoped) {
    emitScopedStringUses(GV, Stub);
    GV->removeDeadConstantUsers();
    GV->eraseFromParent();
  } else {
    emitPersistentBuffer(M, GV, Stub, Placement, Suffix);
  }
  return true;
}

//===----------------------------------------------------------------------===//
// Pass entry point
//===----------------------------------------------------------------------===//

PreservedAnalyses StringEncryptionAESPass::run(Module &M,
                                                ModuleAnalysisManager &) {
  auto Strings = collectStringGlobals(M, /*StrictLinkage=*/true);
  if (Strings.empty())
    return PreservedAnalyses::all();

  auto RNG = getModulePRNG(M, "StringEncryptionAES");
  bool Changed = false;
  for (auto *GV : Strings)
    Changed |= encryptStringGlobalAES(M, GV, RNG);

  return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
}

} // namespace kagura
