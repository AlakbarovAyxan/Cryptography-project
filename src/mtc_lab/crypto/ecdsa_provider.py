"""ECDSA P-256 provider using the cryptography backend."""

from __future__ import annotations

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from mtc_lab.crypto.interfaces import SignatureProvider


class ECDSAP256Provider(SignatureProvider):
    """NIST P-256 ECDSA with SHA-256 and DER SubjectPublicKeyInfo keys."""

    @property
    def algorithm_name(self) -> str:
        return "ECDSA-P256-SHA256"

    @property
    def public_key_encoding(self) -> str:
        return "DER SubjectPublicKeyInfo (SEC1 uncompressed point inside SPKI)"

    @property
    def signature_encoding(self) -> str:
        return "DER-encoded ASN.1 ECDSA-Sig-Value"

    @property
    def signature_size_bytes(self) -> int | None:
        # DER-encoded r and s integers have a variable length.
        return None

    @property
    def public_key_size_bytes(self) -> int:
        return 91

    def _generate_private_key(self) -> ec.EllipticCurvePrivateKey:
        return ec.generate_private_key(ec.SECP256R1())

    def _public_key_for(self, private_key: object) -> ec.EllipticCurvePublicKey:
        if not isinstance(private_key, ec.EllipticCurvePrivateKey):
            raise TypeError("expected a cryptography elliptic-curve private key")
        return private_key.public_key()

    @staticmethod
    def _check_public_key(public_key: object) -> ec.EllipticCurvePublicKey:
        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            raise TypeError("expected an ECDSA public key")
        if not isinstance(public_key.curve, ec.SECP256R1):
            raise ValueError("only the NIST P-256 curve is supported")
        return public_key

    def _serialize_public_key(self, public_key: object) -> bytes:
        key = self._check_public_key(public_key)
        return key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def _load_public_key(self, serialized: bytes) -> ec.EllipticCurvePublicKey:
        try:
            key = serialization.load_der_public_key(serialized)
        except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
            raise ValueError("invalid DER SubjectPublicKeyInfo") from exc
        return self._check_public_key(key)

    def _sign(self, private_key: object, message: bytes) -> bytes:
        if not isinstance(private_key, ec.EllipticCurvePrivateKey):
            raise TypeError("expected an ECDSA private key")
        if not isinstance(private_key.curve, ec.SECP256R1):
            raise ValueError("only the NIST P-256 curve is supported")
        # cryptography returns the required ASN.1 DER ECDSA signature encoding.
        return private_key.sign(message, ec.ECDSA(hashes.SHA256()))

    def _verify(self, public_key: object, message: bytes, signature: bytes) -> None:
        key = self._check_public_key(public_key)
        key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
