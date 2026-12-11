"""Double-Layer Hybrid Encryption & Decryption Engine (Section 4 & Section 7.5).

Cryptographic Standards:
- Data Encryption: AES-256-GCM (streaming, 1 MiB chunks, 96-bit unique nonce, 128-bit auth tag)
- Key Wrapping: RSA-4096-OAEP with SHA-256
- Envelope Format (SBEM_ENC_V1):
    [4 bytes: b"SBEM"]
    [2 bytes: uint16 big-endian format version = 1]
    [4 bytes: uint32 big-endian header_json length]
    [N bytes: UTF-8 JSON header (authenticated as AAD)]
    [M bytes: AES-256-GCM ciphertext]
    [16 bytes: AES-256-GCM authentication tag]
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from app.core.exceptions import BackupTamperedError, DecryptionError, EncryptionError, KeyErrorSBEM

ENVELOPE_MAGIC = b"SBEM"
ENVELOPE_VERSION = 1
GCM_NONCE_SIZE = 12
GCM_TAG_SIZE = 16
AES_KEY_SIZE = 32
CHUNK_SIZE = 1024 * 1024  # 1 MiB


@dataclass
class EncryptionLayerResult:
    layer: int
    key_owner: str
    algorithm: str
    key_wrapping: str
    public_key_fingerprint: str
    output_path: Path
    ciphertext_size_bytes: int


def load_and_validate_rsa_public_key(key_path: Path) -> Tuple[rsa.RSAPublicKey, str]:
    """Load an RSA public key from PEM, validate it is RSA >= 4096 bits, return (key, sha256_fingerprint)."""
    if not key_path.exists() or not key_path.is_file():
        raise KeyErrorSBEM("ERR_PUBLIC_KEY_MISSING", f"Public key not found: {key_path}")
    try:
        pem_bytes = key_path.read_bytes()
        pub_key = serialization.load_pem_public_key(pem_bytes)
    except Exception as exc:
        raise KeyErrorSBEM("ERR_INVALID_PUBLIC_KEY", f"Failed to parse public key {key_path}: {exc}") from exc

    if not isinstance(pub_key, rsa.RSAPublicKey):
        raise KeyErrorSBEM("ERR_INVALID_PUBLIC_KEY", f"Key {key_path} is not an RSA public key")
    if pub_key.key_size < 4096:
        raise KeyErrorSBEM(
            "ERR_INVALID_PUBLIC_KEY",
            f"RSA key size {pub_key.key_size} bits is below required 4096 bits",
        )

    der = pub_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fingerprint = hashlib.sha256(der).hexdigest()
    return pub_key, fingerprint


def load_rsa_private_key(key_path: Path, passphrase: str) -> rsa.RSAPrivateKey:
    """Load a passphrase-protected RSA-4096 private key into memory."""
    if not key_path.exists() or not key_path.is_file():
        raise KeyErrorSBEM("ERR_PRIVATE_KEY_MISSING", f"Private key file not found: {key_path}")
    if not passphrase:
        raise KeyErrorSBEM("ERR_PRIVATE_KEY_AUTH", "Private key passphrase is required")
    try:
        pem_bytes = key_path.read_bytes()
        priv_key = serialization.load_pem_private_key(
            pem_bytes,
            password=passphrase.encode("utf-8"),
        )
    except Exception as exc:
        raise KeyErrorSBEM("ERR_PRIVATE_KEY_AUTH", f"Private key authentication failed: {exc}") from exc

    if not isinstance(priv_key, rsa.RSAPrivateKey):
        raise KeyErrorSBEM("ERR_PRIVATE_KEY_INVALID", "Provided key is not an RSA private key")
    if priv_key.key_size < 4096:
        raise KeyErrorSBEM("ERR_PRIVATE_KEY_INVALID", "RSA private key must be at least 4096 bits")
    return priv_key


def _wrap_aes_key(aes_key: bytes, public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def _unwrap_aes_key(wrapped_key: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def _encrypt_file_with_envelope(
    input_path: Path,
    output_path: Path,
    public_key: rsa.RSAPublicKey,
    layer: int,
    key_owner: str,
) -> Tuple[int, Dict[str, Any]]:
    aes_key = bytearray(os.urandom(AES_KEY_SIZE))
    nonce = os.urandom(GCM_NONCE_SIZE)
    try:
        wrapped_key = _wrap_aes_key(bytes(aes_key), public_key)
        header = {
            "version": ENVELOPE_VERSION,
            "layer": layer,
            "key_owner": key_owner,
            "algorithm": "AES-256-GCM",
            "key_wrapping": "RSA-4096-OAEP-SHA256",
            "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
        }
        header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")

        cipher = Cipher(algorithms.AES(bytes(aes_key)), modes.GCM(nonce))
        encryptor = cipher.encryptor()
        encryptor.authenticate_additional_data(header_bytes)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        ciphertext_bytes = 0
        with input_path.open("rb") as fin, output_path.open("wb") as fout:
            fout.write(ENVELOPE_MAGIC)
            fout.write(struct.pack(">HI", ENVELOPE_VERSION, len(header_bytes)))
            fout.write(header_bytes)

            while True:
                chunk = fin.read(CHUNK_SIZE)
                if not chunk:
                    break
                ct = encryptor.update(chunk)
                if ct:
                    fout.write(ct)
                    ciphertext_bytes += len(ct)

            final_ct = encryptor.finalize()
            if final_ct:
                fout.write(final_ct)
                ciphertext_bytes += len(final_ct)

            fout.write(encryptor.tag)

        return ciphertext_bytes, header
    except Exception as exc:
        raise EncryptionError(f"Layer {layer} ({key_owner}) encryption failed: {exc}") from exc
    finally:
        for i in range(len(aes_key)):
            aes_key[i] = 0


def read_envelope_header(encrypted_path: Path) -> Tuple[Dict[str, Any], bytes, int, int]:
    """Parse and validate envelope header; return (header_dict, header_bytes, ct_offset, ct_length)."""
    if not encrypted_path.exists() or not encrypted_path.is_file():
        raise DecryptionError("ERR_ENVELOPE_MISSING", f"Encrypted file not found: {encrypted_path}")

    file_size = encrypted_path.stat().st_size
    min_size = 4 + 2 + 4 + GCM_TAG_SIZE
    if file_size < min_size:
        raise BackupTamperedError("Encrypted package is truncated or malformed")

    with encrypted_path.open("rb") as f:
        magic = f.read(4)
        if magic != ENVELOPE_MAGIC:
            raise BackupTamperedError("Invalid SBEM envelope magic bytes")
        version, header_len = struct.unpack(">HI", f.read(6))
        if version != ENVELOPE_VERSION:
            raise BackupTamperedError(f"Unsupported envelope version: {version}")
        if header_len <= 0 or 10 + header_len + GCM_TAG_SIZE > file_size:
            raise BackupTamperedError("Corrupted envelope header length")
        header_bytes = f.read(header_len)

    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except Exception as exc:
        raise BackupTamperedError(f"Malformed envelope JSON header: {exc}") from exc

    required_keys = {"version", "layer", "key_owner", "algorithm", "key_wrapping", "wrapped_key", "nonce"}
    if not required_keys.issubset(header.keys()):
        raise BackupTamperedError("Envelope header missing required cryptographic fields")
    if header["algorithm"] != "AES-256-GCM" or header["key_wrapping"] != "RSA-4096-OAEP-SHA256":
        raise BackupTamperedError("Unsupported cryptographic algorithm in envelope")

    ct_offset = 10 + header_len
    ct_length = file_size - ct_offset - GCM_TAG_SIZE
    if ct_length < 0:
        raise BackupTamperedError("Encrypted payload size is negative")
    return header, header_bytes, ct_offset, ct_length


def _decrypt_file_with_envelope(
    encrypted_path: Path,
    output_path: Path,
    private_key: rsa.RSAPrivateKey,
    expected_layer: int,
    expected_key_owner: str,
) -> Dict[str, Any]:
    header, header_bytes, ct_offset, ct_length = read_envelope_header(encrypted_path)

    if int(header["layer"]) != expected_layer or header["key_owner"] != expected_key_owner:
        raise DecryptionError(
            "ERR_LAYER_MISMATCH",
            f"Expected Layer {expected_layer} ({expected_key_owner}), got Layer {header['layer']} ({header['key_owner']})",
        )

    try:
        wrapped_key = base64.b64decode(header["wrapped_key"])
        nonce = base64.b64decode(header["nonce"])
    except Exception as exc:
        raise BackupTamperedError(f"Invalid base64 cryptographic parameters: {exc}") from exc

    if len(nonce) != GCM_NONCE_SIZE:
        raise BackupTamperedError("Invalid AES-GCM nonce length")

    try:
        aes_key = bytearray(_unwrap_aes_key(wrapped_key, private_key))
    except Exception as exc:
        raise DecryptionError(
            "ERR_KEY_UNWRAP_FAILED",
            f"Failed to unwrap Layer {expected_layer} ({expected_key_owner}) AES key with provided private key",
            details=str(exc),
        ) from exc

    try:
        with encrypted_path.open("rb") as fin:
            fin.seek(ct_offset + ct_length)
            tag = fin.read(GCM_TAG_SIZE)
            if len(tag) != GCM_TAG_SIZE:
                raise BackupTamperedError("Missing AES-GCM authentication tag")

            cipher = Cipher(algorithms.AES(bytes(aes_key)), modes.GCM(nonce, tag))
            decryptor = cipher.decryptor()
            decryptor.authenticate_additional_data(header_bytes)

            fin.seek(ct_offset)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            remaining = ct_length
            with output_path.open("wb") as fout:
                while remaining > 0:
                    to_read = min(CHUNK_SIZE, remaining)
                    chunk = fin.read(to_read)
                    if not chunk:
                        raise BackupTamperedError("Unexpected EOF while reading ciphertext")
                    pt = decryptor.update(chunk)
                    if pt:
                        fout.write(pt)
                    remaining -= len(chunk)

                final_pt = decryptor.finalize()
                if final_pt:
                    fout.write(final_pt)

        return header
    except InvalidTag as exc:
        if output_path.exists():
            output_path.unlink(missing_ok=True)
        raise BackupTamperedError(
            f"AES-256-GCM authentication tag verification failed for Layer {expected_layer} — backup may be tampered!"
        ) from exc
    except (BackupTamperedError, DecryptionError):
        if output_path.exists():
            output_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        if output_path.exists():
            output_path.unlink(missing_ok=True)
        raise DecryptionError("ERR_DECRYPTION_FAILED", f"Layer {expected_layer} decryption failed: {exc}") from exc
    finally:
        for i in range(len(aes_key)):
            aes_key[i] = 0


class DoubleLayerEncryptionEngine:
    """Implements the exact 2-layer encryption and decryption sequence."""

    @staticmethod
    def encrypt_layer1_client(
        stage1_zip_path: Path,
        client_public_key_path: Path,
        output_layer1_path: Path,
    ) -> EncryptionLayerResult:
        if not stage1_zip_path.exists():
            raise EncryptionError(f"Stage 1 ZIP not found: {stage1_zip_path}")
        client_pub, fingerprint = load_and_validate_rsa_public_key(client_public_key_path)
        ct_size, _ = _encrypt_file_with_envelope(
            input_path=stage1_zip_path,
            output_path=output_layer1_path,
            public_key=client_pub,
            layer=1,
            key_owner="CLIENT",
        )
        return EncryptionLayerResult(
            layer=1,
            key_owner="CLIENT",
            algorithm="AES-256-GCM",
            key_wrapping="RSA-4096-OAEP-SHA256",
            public_key_fingerprint=fingerprint,
            output_path=output_layer1_path,
            ciphertext_size_bytes=ct_size,
        )

    @staticmethod
    def encrypt_layer2_abm(
        layer1_package_path: Path,
        metadata_json_path: Path,
        abm_public_key_path: Path,
        output_final_path: Path,
        work_dir: Path,
    ) -> EncryptionLayerResult:
        if not layer1_package_path.exists():
            raise EncryptionError(f"Layer 1 package not found: {layer1_package_path}")
        if not metadata_json_path.exists():
            raise EncryptionError(f"metadata.json not found: {metadata_json_path}")

        abm_pub, fingerprint = load_and_validate_rsa_public_key(abm_public_key_path)
        inner_container_path = work_dir / "layer2_inner_container.zip"
        try:
            with zipfile.ZipFile(inner_container_path, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as zf:
                zf.write(layer1_package_path, arcname="layer1_package.enc")
                zf.write(metadata_json_path, arcname="metadata.json")

            ct_size, _ = _encrypt_file_with_envelope(
                input_path=inner_container_path,
                output_path=output_final_path,
                public_key=abm_pub,
                layer=2,
                key_owner="ABM",
            )
        finally:
            if inner_container_path.exists():
                inner_container_path.unlink(missing_ok=True)

        return EncryptionLayerResult(
            layer=2,
            key_owner="ABM",
            algorithm="AES-256-GCM",
            key_wrapping="RSA-4096-OAEP-SHA256",
            public_key_fingerprint=fingerprint,
            output_path=output_final_path,
            ciphertext_size_bytes=ct_size,
        )

    @staticmethod
    def decrypt_layer2_abm(
        encrypted_backup_path: Path,
        abm_private_key_path: Path,
        abm_passphrase: str,
        work_dir: Path,
    ) -> Tuple[Path, Path]:
        """Decrypt Layer 2 with ABM Private Key, returning (layer1_package_path, metadata_json_path)."""
        abm_priv = load_rsa_private_key(abm_private_key_path, abm_passphrase)
        inner_container_path = work_dir / "decrypted_inner_container.zip"
        try:
            _decrypt_file_with_envelope(
                encrypted_path=encrypted_backup_path,
                output_path=inner_container_path,
                private_key=abm_priv,
                expected_layer=2,
                expected_key_owner="ABM",
            )
            layer1_out = work_dir / "layer1_package.enc"
            metadata_out = work_dir / "metadata.json"
            with zipfile.ZipFile(inner_container_path, "r") as zf:
                names = set(zf.namelist())
                if "layer1_package.enc" not in names or "metadata.json" not in names:
                    raise BackupTamperedError("Layer 2 inner container is missing layer1_package.enc or metadata.json")
                with zf.open("layer1_package.enc", "r") as src, layer1_out.open("wb") as dst:
                    while True:
                        chunk = src.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        dst.write(chunk)
                with zf.open("metadata.json", "r") as src, metadata_out.open("wb") as dst:
                    while True:
                        chunk = src.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        dst.write(chunk)
            return layer1_out, metadata_out
        finally:
            del abm_priv
            if inner_container_path.exists():
                inner_container_path.unlink(missing_ok=True)

    @staticmethod
    def decrypt_layer1_client(
        layer1_package_path: Path,
        client_private_key_path: Path,
        client_passphrase: str,
        output_stage1_zip_path: Path,
    ) -> Path:
        """Decrypt Layer 1 with Client Private Key, returning stage1_backup.zip path."""
        client_priv = load_rsa_private_key(client_private_key_path, client_passphrase)
        try:
            _decrypt_file_with_envelope(
                encrypted_path=layer1_package_path,
                output_path=output_stage1_zip_path,
                private_key=client_priv,
                expected_layer=1,
                expected_key_owner="CLIENT",
            )
            return output_stage1_zip_path
        finally:
            del client_priv
