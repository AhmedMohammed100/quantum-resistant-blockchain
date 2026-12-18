from __future__ import annotations

import unittest
from unittest.mock import patch

from qr_blockchain.crypto import get_signature_verifier
from qr_chain_mldsa_backend import oqs_backend as mldsa


class _FakeMLDSASignature:
    def __init__(self, mechanism: str, secret_key: bytes | None = None):
        self.mechanism = mechanism
        self.secret_key = secret_key

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        return signature == b"valid-signature" and public_key == b"valid-public-key"

    def sign(self, message: bytes) -> bytes:
        return b"valid-signature"


class _FakeMLDSAOQS:
    __name__ = "oqs"

    def get_enabled_sig_mechanisms(self) -> list[str]:
        return ["ML-DSA-65"]

    def Signature(self, mechanism: str, secret_key: bytes | None = None) -> _FakeMLDSASignature:
        return _FakeMLDSASignature(mechanism, secret_key)


class MLDSA65RuntimeHardeningTests(unittest.TestCase):
    """Live liboqs checks plus deterministic parser/provider-boundary regressions."""

    def test_live_backend_round_trip_and_rejects_tampering(self) -> None:
        provider = get_signature_verifier("mldsa65_oqs_v1")
        status = provider.backend_status()
        if not status.get("available", False):
            self.skipTest(
                "ML-DSA-65 OQS runtime unavailable: "
                + str(status.get("error", status.get("notes", "backend unavailable")))
            )

        self.assertEqual(status.get("selected_mechanism"), "ML-DSA-65")
        self.assertIn("FIPS 204", str(status.get("standardization", "")))

        keypair = provider.generate_keypair()
        message = b"QBC ML-DSA-65 hardening test v1"
        public_key, signature = provider.sign(keypair, message)

        self.assertEqual(provider.derive_address(keypair), provider.address_from_public_key(public_key))
        self.assertTrue(provider.verify(message, signature, public_key))
        self.assertFalse(provider.verify(message + b"!", signature, public_key))

        other_keypair = provider.generate_keypair()
        other_public_key = provider.export_public_key(other_keypair)
        self.assertFalse(provider.verify(message, signature, other_public_key))

    def test_malformed_signature_is_rejected_not_raised(self) -> None:
        provider = get_signature_verifier("mldsa65_oqs_v1")
        self.assertFalse(
            provider.verify(
                b"message",
                {"library": "oqs", "mechanism": "ML-DSA-65", "signature_hex": "not-hex"},
                {
                    "library": "oqs",
                    "mechanism": "ML-DSA-65",
                    "public_key_hex": "not-hex",
                },
            )
        )

    def test_malformed_and_truncated_public_keys_and_signatures_fail_closed(self) -> None:
        valid_public_key = {
            "library": "oqs",
            "mechanism": "ML-DSA-65",
            "public_key_hex": b"valid-public-key".hex(),
        }
        valid_signature = {
            "library": "oqs",
            "mechanism": "ML-DSA-65",
            "signature_hex": b"valid-signature".hex(),
        }
        malformed_cases = (
            ({**valid_public_key, "public_key_hex": "not-hex"}, valid_signature),
            ({**valid_public_key, "public_key_hex": "00"}, valid_signature),
            (valid_public_key, {**valid_signature, "signature_hex": "not-hex"}),
            (valid_public_key, {**valid_signature, "signature_hex": "00"}),
            ({**valid_public_key, "public_key_hex": bytes(4096).hex()}, valid_signature),
            (valid_public_key, {**valid_signature, "signature_hex": bytes(4096).hex()}),
        )
        with patch.object(mldsa, "_load_oqs", return_value=_FakeMLDSAOQS()):
            provider = get_signature_verifier("mldsa65_oqs_v1")
            for public_key, signature in malformed_cases:
                with self.subTest(public_key=public_key, signature=signature):
                    self.assertFalse(provider.verify(b"message", signature, public_key))

    def test_algorithm_parameter_mismatch_is_rejected_before_backend_load(self) -> None:
        public_key = {
            "library": "oqs",
            "mechanism": "ML-DSA-65",
            "public_key_hex": b"valid-public-key".hex(),
        }
        signature = {
            "library": "oqs",
            "mechanism": "ML-DSA-44",
            "signature_hex": b"valid-signature".hex(),
        }
        with patch.object(mldsa, "_load_oqs", side_effect=AssertionError("mismatched profile reached liboqs")):
            self.assertFalse(mldsa.verify(b"message", signature, public_key))

    def test_native_verifier_exception_fails_closed_at_provider_boundary(self) -> None:
        class ExplodingSignature(_FakeMLDSASignature):
            def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
                raise RuntimeError("native verifier rejected malformed key material")

        class ExplodingOQS(_FakeMLDSAOQS):
            def Signature(self, mechanism: str, secret_key: bytes | None = None) -> ExplodingSignature:
                return ExplodingSignature(mechanism, secret_key)

        provider = get_signature_verifier("mldsa65_oqs_v1")
        public_key = {
            "library": "oqs",
            "mechanism": "ML-DSA-65",
            "public_key_hex": b"valid-public-key".hex(),
        }
        signature = {
            "library": "oqs",
            "mechanism": "ML-DSA-65",
            "signature_hex": b"valid-signature".hex(),
        }
        with patch.object(mldsa, "_load_oqs", return_value=ExplodingOQS()):
            self.assertFalse(provider.verify(b"message", signature, public_key))

    def test_malformed_private_key_fails_signing_without_fallback(self) -> None:
        keypair = mldsa.OQSMLDSAKeyPair(
            mechanism="ML-DSA-65",
            public_key_hex=b"valid-public-key".hex(),
            secret_key_hex="not-hex",
        )
        with patch.object(mldsa, "_load_oqs", return_value=_FakeMLDSAOQS()):
            with self.assertRaisesRegex(ValueError, "non-hexadecimal"):
                mldsa.sign(keypair, b"message")


    def test_provider_initialization_failure_is_a_controlled_verification_failure(self) -> None:
        provider = get_signature_verifier("mldsa65_oqs_v1")
        public_key = {
            "library": "oqs",
            "mechanism": "ML-DSA-65",
            "public_key_hex": b"valid-public-key".hex(),
        }
        signature = {
            "library": "oqs",
            "mechanism": "ML-DSA-65",
            "signature_hex": b"valid-signature".hex(),
        }
        with patch.object(mldsa, "_load_oqs", side_effect=RuntimeError("native provider initialization failed")) as load:
            self.assertFalse(provider.verify(b"message", signature, public_key))
        load.assert_called_once_with()



if __name__ == "__main__":
    unittest.main()
