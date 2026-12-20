"""Device command contracts without SDKs, connected hardware or signing keys."""
from pathlib import Path
import plistlib
from types import SimpleNamespace
import subprocess
import sys
import unittest
from unittest.mock import patch

import smoke


class DeviceTest(unittest.TestCase):
    def test_android_cleanup_on_failure(self):
        with patch.object(smoke, "run", side_effect=[
            "device", "", "", subprocess.CalledProcessError(1, "adb"), ""
        ]) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                smoke.run_android("serial", Path("test-bin"))
        calls = [call.args for call in run.call_args_list]
        self.assertTrue(all(args[:3] == ("adb", "-s", "serial") for args in calls))
        self.assertEqual(calls[-1][3:], ("shell", "rm", "-f", calls[1][-1]))

    def test_ios_rejects_unrelated_app_before_signing(self):
        profile = {"Entitlements": {"application-identifier": "TEAM.org.example.other",
                                    "get-task-allow": True}, "ProvisionedDevices": ["udid"]}
        args = SimpleNamespace(profile="test.mobileprovision", device="udid")
        with patch.object(smoke, "run", return_value=plistlib.dumps(profile).decode()) as run:
            with self.assertRaisesRegex(ValueError, "profile"):
                smoke.sign_and_run_ios(args, Path("binary"))
            run.assert_called_once()

    def test_successful_launch_without_marker_is_a_failure(self):
        argv = ["smoke.py", "android", "--device", "serial", "--ndk-bin", "ndk",
                "--plugin", "plugin"]
        with patch.object(sys, "argv", argv), patch.object(smoke, "compile_subject"), \
                patch.object(smoke, "run"), patch.object(smoke, "run_android", return_value=""):
            with self.assertRaisesRegex(ValueError, "successful computation"):
                smoke.main()

    def test_build_only_never_uses_adb(self):
        argv = ["smoke.py", "android", "--build-only", "--ndk-bin", "ndk", "--plugin", "plugin"]
        with patch.object(sys, "argv", argv), patch.object(smoke, "compile_subject"), \
                patch.object(smoke, "run") as run:
            smoke.main()
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0].name, "aarch64-linux-android21-clang")
