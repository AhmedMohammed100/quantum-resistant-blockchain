from __future__ import annotations

import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class NativeCryptoBuildPinTests(unittest.TestCase):
    def test_mldsa_runtime_pin_matches_requirements_and_ci_build(self) -> None:
        lock = json.loads((ROOT / "native-crypto-build-lock.json").read_text(encoding="utf-8"))
        profile = lock["profiles"]["mldsa65-ci"]
        requirement = (ROOT / "requirements-oqs.txt").read_text(encoding="utf-8")
        workflow = (ROOT / ".github/workflows/hardening.yml").read_text(encoding="utf-8")

        self.assertEqual(profile["status"], "pinned-and-built-in-ci")
        self.assertIn(f'liboqs-python=={profile["python_binding"]["version"]}', requirement)
        self.assertEqual(profile["python_binding"]["version"], "0.16.0.2")
        self.assertEqual(profile["python_binding"]["source"], "https://github.com/open-quantum-safe/liboqs-python")
        self.assertRegex(profile["python_binding"]["commit"], r"^[0-9a-f]{40}$")
        self.assertIn(profile["native_library"]["commit"], workflow)
        self.assertIn(f'PYOQS_VERSION: "{profile["native_library"]["version"]}"', workflow)
        self.assertIn(f'runs-on: {profile["build"]["runner"]}', workflow)

        required_build_options = (
            "CC=gcc-13 CXX=g++-13",
            "-DCMAKE_BUILD_TYPE=Release",
            "-DBUILD_SHARED_LIBS=ON",
            "-DOQS_BUILD_ONLY_LIB=ON",
            "-DOQS_USE_OPENSSL=OFF",
            "-DOQS_MINIMAL_BUILD=SIG_ml_dsa_65",
            "-DOQS_ENABLE_SIG_ML_DSA=ON",
            "-DOQS_ENABLE_SIG_ml_dsa_65=ON",
            'native_version != "0.16.0"',
        )
        for option in required_build_options:
            with self.subTest(option=option):
                self.assertIn(option, workflow)

        report_fields = (
            '"native_liboqs_version": native_liboqs_version',
            '"native_build_profile": native_build_profile',
            '["profiles"]["mldsa65-ci"]',
        )
        for field in report_fields:
            with self.subTest(field=field):
                self.assertIn(field, workflow)

    def test_stateful_fuzz_build_is_pinned_and_separate(self) -> None:
        lock = json.loads((ROOT / "native-crypto-build-lock.json").read_text(encoding="utf-8"))
        profile = lock["profiles"]["stateful-asan-fuzz"]
        workflow = (ROOT / ".github/workflows/native-stateful-signature-fuzz.yml").read_text(encoding="utf-8")

        self.assertEqual(profile["status"], "pinned-and-built-in-ci")
        self.assertIn(profile["native_library"]["commit"], workflow)
        for option in (
            "-fsanitize=address,fuzzer-no-link",
            "-fsanitize=address",
            "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
            "-DOQS_USE_OPENSSL=OFF",
            "-DOQS_ENABLE_SIG_STFL_LMS=ON",
            "-DOQS_ENABLE_SIG_STFL_XMSS=ON",
            "-DOQS_HAZARDOUS_EXPERIMENTAL_ENABLE_SIG_STFL_KEY_SIG_GEN=OFF",
            "nightly-2026-11-15",
            "cargo install --locked cargo-fuzz --version 0.13.2",
        ):
            with self.subTest(option=option):
                self.assertIn(option, workflow)

        self.assertNotEqual(
            profile["native_library"]["commit"],
            lock["profiles"]["mldsa65-ci"]["native_library"]["commit"],
        )

    def test_rust_native_link_is_not_misrepresented_as_pinned(self) -> None:
        lock = json.loads((ROOT / "native-crypto-build-lock.json").read_text(encoding="utf-8"))
        profile = lock["profiles"]["rust-native-signer-liboqs-link"]
        build_script = (ROOT / "crates/qr_chain_native_signer/build.rs").read_text(encoding="utf-8")

        self.assertEqual(profile["status"], "host-provided-not-release-qualified")
        self.assertFalse(profile["production_use"])
        self.assertIn("LIBOQS_DIR", build_script)
        self.assertIn("C:/Users/Ahmed/_oqs", build_script)


if __name__ == "__main__":
    unittest.main()
