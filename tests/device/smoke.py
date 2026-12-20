#!/usr/bin/env python3
"""Build a transformed ARM64 smoke test and optionally run on one named device."""
import argparse
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import uuid


def run(*command):
    result = subprocess.run(command, stdout=subprocess.PIPE, check=True, timeout=120)
    return result.stdout.decode("utf-8", errors="replace").strip()


def compile_subject(args, directory):
    target = "arm64-apple-ios15.0" if args.platform == "ios" else "aarch64-linux-android21"
    source = Path(__file__).with_name("smoke.c")
    original = directory / "input.ll"
    transformed = directory / "output.ll"
    obj = directory / "subject.o"
    clang = args.llvm_bin / "clang"
    sdk = (["-isysroot", run("xcrun", "--sdk", "iphoneos", "--show-sdk-path")]
           if args.platform == "ios" else [])
    run(clang, "-target", target, *sdk, "-O0", "-Xclang", "-disable-O0-optnone",
        "-fPIC", "-S", "-emit-llvm", source, "-o", original)
    run(args.llvm_bin / "opt", f"-load-pass-plugin={args.plugin}", "-kagura-seed=32",
        "-passes=function(kagura-bbs),verify", "-S", original, "-o", transformed)
    if not re.search(r"br label %[^\s,]*split", transformed.read_text()):
        raise ValueError("Missing block split in transformed IR")
    run(clang, "-target", target, *sdk, "-fPIC", "-c", transformed, "-o", obj)
    return obj


def run_android(device, binary):
    remote = "/data/local/tmp/kagura-" + uuid.uuid4().hex
    adb = ("adb", "-s", device)
    if run(*adb, "get-state") != "device":
        raise ValueError("Android device is not ready")
    try:
        run(*adb, "push", binary, remote)
        run(*adb, "shell", "chmod", "700", remote)
        return run(*adb, "shell", remote)
    finally:
        run(*adb, "shell", "rm", "-f", remote)


def sign_and_run_ios(args, binary):
    # Only accept an explicit test-app profile. Do not reuse a production ID.
    profile = plistlib.loads(run("security", "cms", "-D", "-i", args.profile).encode())
    entitlements = profile["Entitlements"]
    app_id = entitlements["application-identifier"]
    bundle = app_id.partition(".")[2]
    if ("*" in bundle or not bundle.endswith(".kagura-smoke")
            or not entitlements.get("get-task-allow")
            or args.device not in profile.get("ProvisionedDevices", [])):
        raise ValueError("Use a device development profile for an explicit *.kagura-smoke ID")
    app = binary.parent / "KaguraSmoke.app"
    app.mkdir()
    shutil.copy2(binary, app / binary.name)
    shutil.copyfile(args.profile, app / "embedded.mobileprovision")
    (app / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleExecutable": binary.name, "CFBundleIdentifier": bundle,
        "CFBundleName": "KaguraSmoke", "CFBundleVersion": "1",
        "CFBundleShortVersionString": "1.0", "CFBundlePackageType": "APPL",
        "CFBundleSupportedPlatforms": ["iPhoneOS"], "UIDeviceFamily": [1, 2],
        "MinimumOSVersion": "15.0",
    }))
    rights = binary.parent / "entitlements.plist"
    rights.write_bytes(plistlib.dumps({"application-identifier": app_id,
        "com.apple.developer.team-identifier": profile["TeamIdentifier"][0],
        "get-task-allow": True}))
    run("codesign", "--sign", args.identity, "--entitlements", rights, app)
    ctl = ("xcrun", "devicectl", "device")
    run(*ctl, "install", "app", "--device", args.device, app)
    return run(*ctl, "process", "launch", "--device", args.device, "--console", bundle)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=["android", "ios"])
    parser.add_argument("--plugin", required=True, type=Path)
    parser.add_argument("--llvm-bin", type=Path,
                        default=Path(os.getenv("LLVM_PREFIX", "/usr")) / "bin")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build-only", action="store_true", help="Cross-link without device access")
    mode.add_argument("--device", help="ADB serial or iOS UDID")
    parser.add_argument("--ndk-bin", type=Path, help="NDK toolchain bin directory (Android)")
    parser.add_argument("--profile", type=Path, help="Development .mobileprovision (iOS)")
    parser.add_argument("--identity", help="Apple Development signing identity (iOS)")
    args = parser.parse_args()
    if args.platform == "android" and not args.ndk_bin:
        parser.error("Android requires --ndk-bin")
    if not args.build_only and not args.device:
        parser.error("--device requires an explicit device identifier")
    if args.platform == "ios" and args.device and not (args.identity and args.profile):
        parser.error("iOS device runs require --identity and --profile")
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        obj = compile_subject(args, directory)
        binary = directory / "KaguraSmoke"
        if args.platform == "android":
            run(args.ndk_bin / "aarch64-linux-android21-clang", "-pie", obj, "-o", binary)
        else:
            sdk = run("xcrun", "--sdk", "iphoneos", "--show-sdk-path")
            run("xcrun", "--sdk", "iphoneos", "clang", "-target", "arm64-apple-ios15.0",
                "-isysroot", sdk, obj, "-o", binary)
        if args.build_only:
            print(f"Cross-linked for {args.platform}. No device execution requested.")
            return
        output = (run_android(args.device, binary) if args.platform == "android"
                  else sign_and_run_ios(args, binary))
        if "KAGURA_DEVICE_SMOKE_OK" not in output.splitlines():
            raise ValueError("Device did not report a successful computation")
        print(f"Smoke test passed on {args.platform}")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Device smoke test failed: {error}")
