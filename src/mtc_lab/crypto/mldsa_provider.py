"""Standardized ML-DSA-44 provider using cryptography's backend."""

from __future__ import annotations

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from mtc_lab.crypto.interfaces import SignatureProvider


class MLDSA44Provider(SignatureProvider):
    """FIPS 204 ML-DSA-44 with DER SubjectPublicKeyInfo and raw signatures."""

    @property
    def algorithm_name(self) -> str:
        return "ML-DSA-44"

    @property
    def public_key_encoding(self) -> str:
        return "DER SubjectPublicKeyInfo (1312-byte ML-DSA-44 key in SPKI)"

    @property
    def signature_encoding(self) -> str:
        return "Raw standardized ML-DSA-44 signature bytes"

    @property
    def signature_size_bytes(self) -> int:
        return 2420

    @property
    def public_key_size_bytes(self) -> int:
        return 1334

    def _generate_private_key(self) -> mldsa.MLDSA44PrivateKey:
        try:
            return mldsa.MLDSA44PrivateKey.generate()
        except UnsupportedAlgorithm as exc:
            raise RuntimeError("cryptography backend does not support ML-DSA-44") from exc

    def _public_key_for(self, private_key: object) -> mldsa.MLDSA44PublicKey:
        if not isinstance(private_key, mldsa.MLDSA44PrivateKey):
            raise TypeError("expected an ML-DSA-44 private key")
        return private_key.public_key()

    @staticmethod
    def _check_public_key(public_key: object) -> mldsa.MLDSA44PublicKey:
        if not isinstance(public_key, mldsa.MLDSA44PublicKey):
            raise TypeError("expected an ML-DSA-44 public key")
        return public_key

    def _serialize_public_key(self, public_key: object) -> bytes:
        key = self._check_public_key(public_key)
        return key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def _load_public_key(self, serialized: bytes) -> mldsa.MLDSA44PublicKey:
        try:
            key = serialization.load_der_public_key(serialized)
        except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
            raise ValueError("invalid DER SubjectPublicKeyInfo") from exc
        return self._check_public_key(key)

    def _sign(self, private_key: object, message: bytes) -> bytes:
        if not isinstance(private_key, mldsa.MLDSA44PrivateKey):
            raise TypeError("expected an ML-DSA-44 private key")
        return private_key.sign(message)

    def _verify(self, public_key: object, message: bytes, signature: bytes) -> None:
        key = self._check_public_key(public_key)
        key.verify(signature, message)
