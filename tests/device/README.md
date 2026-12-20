# ARM64 device smoke test

This test compiles a small C program with upstream LLVM, verifies that the
basic-block splitting pass changed the IR, then links it with the platform
toolchain. The program checks three Fibonacci results before printing a
success marker. The runner requires both a successful command and the marker.

Use a loadable plugin built with the same LLVM as `$LLVM_PREFIX/bin`. Override
the directory with `--llvm-bin`. Each device invocation targets one development
device. Use `--build-only` in place of `--device` and signing arguments for
a temporary cross-link check without contacting a device. Hosted CI runs this
build-only mode. Neither mode validates an entire app or a device farm.

## Android

Use an authorized ARM64 device with USB debugging enabled and `adb` on PATH.
Set `NDK_BIN` to the NDK's `toolchains/llvm/prebuilt/<host>/bin` directory.

```bash
python3 tests/device/smoke.py android --plugin "$PLUGIN" \
  --ndk-bin "$NDK_BIN" --device "$ANDROID_SERIAL"
```

The runner pushes a uniquely named executable to `/data/local/tmp`, runs it
as the shell user and attempts to remove it even on failure. No APK is installed.

## iOS

Use macOS with Xcode and `devicectl`, a paired, unlocked ARM64 device in
Developer Mode and a local Apple Development identity. Supply a development
provisioning profile listing the device's UDID and an explicit test app ID
ending in `.kagura-smoke`, for example `org.example.kagura-smoke`. Keep signing
material outside the checkout.

```bash
python3 tests/device/smoke.py ios --plugin "$PLUGIN" \
  --device "$IOS_UDID" --identity "$SIGNING_IDENTITY" --profile "$MOBILEPROVISION"
```

The runner signs a temporary app locally, installs it and reads the launch
console. Installing replaces an existing app with the same bundle ID. The
test app stays installed so you can inspect it or remove it from the device.
