"""Shared Cryptographic Library: Two-Stage Hybrid Streaming Encryption & Decryption.

Architecture:
- Stage 1 Encryption:
  * Random 256-bit DEK_1 + 96-bit base nonce_1.
  * Chunked streaming AES-256-GCM (AAD binds file_id | chunk_index | is_final).
  * DEK_1 wrapped with Stage 1 RSA-4096 Public Key (OAEP + SHA-256).
- Verified Metadata Generation:
  * Versioned JSON (schema v1.0) with all 16 required verified fields.
- Stage 2 Encryption:
  * Package = [4-byte inner_header_len][inner_header_json][stage1_ciphertext_stream]
  * Independent random 256-bit DEK_2 + 96-bit base nonce_2.
  * Chunked streaming AES-256-GCM (AAD binds package_id | chunk_index | is_final).
  * DEK_2 wrapped with Stage 2 RSA-4096 Public Key (OAEP + SHA-256).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

STREAM_MAGIC = b"SBEM1"
DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB


def _derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    idx_bytes = chunk_index.to_bytes(12, "big")
    return bytes(a ^ b for a, b in zip(base_nonce, idx_bytes))


def wrap_aes_key(dek: bytes, public_key: RSAPublicKey) -> bytes:
    return public_key.encrypt(
        dek,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def unwrap_aes_key(wrapped_dek: bytes, private_key: RSAPrivateKey) -> bytes:
    return private_key.decrypt(
        wrapped_dek,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def _encrypt_stream(
    fin: BinaryIO,
    fout: BinaryIO,
    *,
    dek: bytes,
    base_nonce: bytes,
    binding_id: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> tuple[int, str]:
    """Stream-encrypt `fin` into `fout` using chunked AES-256-GCM.
    Returns (chunk_count, aggregate_tag_b64).
    """
    aesgcm = AESGCM(dek)
    fout.write(STREAM_MAGIC)
    fout.write(struct.pack(">I", chunk_size))

    chunk_index = 0
    tag_digest = hashlib.sha256()

    current = fin.read(chunk_size)
    while True:
        nxt = fin.read(chunk_size)
        is_final = len(nxt) == 0
        nonce = _derive_chunk_nonce(base_nonce, chunk_index)
        aad = f"{binding_id}|{chunk_index}|{int(is_final)}".encode("utf-8")
        ct = aesgcm.encrypt(nonce, current, aad)
        # AESGCM appends 16-byte tag at the end of ct
        tag_digest.update(ct[-16:])
        fout.write(struct.pack(">I", len(ct)))
        fout.write(ct)
        chunk_index += 1
        if is_final:
            break
        current = nxt

    return chunk_index, base64.b64encode(tag_digest.digest()[:16]).decode("ascii")


def _decrypt_stream(
    fin: BinaryIO,
    fout: BinaryIO,
    *,
    dek: bytes,
    base_nonce: bytes,
    binding_id: str,
    expected_chunk_count: int,
) -> None:
    """Stream-decrypt `fin` into `fout`, verifying every chunk's GCM tag and sequence."""
    magic = fin.read(len(STREAM_MAGIC))
    if magic != STREAM_MAGIC:
        raise ValueError("Invalid encrypted stream magic header.")
    (chunk_size,) = struct.unpack(">I", fin.read(4))
    if chunk_size <= 0:
        raise ValueError("Invalid encrypted stream chunk size.")

    aesgcm = AESGCM(dek)
    chunk_index = 0

    while True:
        len_bytes = fin.read(4)
        if not len_bytes:
            break
        if len(len_bytes) != 4:
            raise ValueError("Truncated encrypted chunk length.")
        (ct_len,) = struct.unpack(">I", len_bytes)
        ct = fin.read(ct_len)
        if len(ct) != ct_len:
            raise ValueError("Truncated encrypted chunk payload.")

        is_final = chunk_index == (expected_chunk_count - 1)
        nonce = _derive_chunk_nonce(base_nonce, chunk_index)
        aad = f"{binding_id}|{chunk_index}|{int(is_final)}".encode("utf-8")
        try:
            pt = aesgcm.decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise InvalidTag(
                f"AES-GCM authentication tag verification failed at chunk {chunk_index}."
            ) from exc
        fout.write(pt)
        chunk_index += 1

    if chunk_index != expected_chunk_count:
        raise ValueError(
            f"Stream chunk count mismatch: expected {expected_chunk_count}, got {chunk_index}."
        )


@dataclass
class Stage1Result:
    ciphertext_path: Path
    key_id: str
    algorithm: str
    nonce_b64: str
    wrapped_dek_b64: str
    tag_b64: str
    chunk_size: int
    chunk_count: int
    encrypted_at: datetime


@dataclass
class Stage2Result:
    package_path: Path
    package_uuid: str
    key_id: str
    algorithm: str
    nonce_b64: str
    wrapped_dek_b64: str
    tag_b64: str
    chunk_size: int
    chunk_count: int
    encrypted_at: datetime
    verified_metadata_sha256: str
    package_size_bytes: int
    package_sha256: str


def build_verified_metadata(
    *,
    file_uuid: str,
    original_name: str,
    relative_path: str,
    file_extension: str,
    mime_type: str,
    original_size: int,
    sha256_hash: str,
    verification_status: str,
    verification_timestamp: datetime,
    stage1: Stage1Result,
    source_server_id: int,
    backup_batch_id: str,
    app_version: str,
) -> dict:
    """Module E: Generate versioned Verified Metadata JSON (no secrets/keys)."""
    return {
        "schema_version": "1.0",
        "file_id": file_uuid,
        "original_file_name": original_name,
        "original_relative_path": relative_path,
        "original_file_extension": file_extension,
        "mime_type": mime_type,
        "original_file_size": original_size,
        "sha256_hash": sha256_hash,
        "verification_status": verification_status,
        "verification_timestamp": verification_timestamp.isoformat(),
        "encryption_timestamp": stage1.encrypted_at.isoformat(),
        "encryption_algorithm": stage1.algorithm,
        "encryption_key_id": stage1.key_id,
        "stage1_encryption_status": "ENCRYPTED",
        "source_server_id": source_server_id,
        "backup_batch_id": backup_batch_id,
        "application_version": app_version,
    }


def encrypt_stage1(
    source_path: Path,
    dest_stage1_path: Path,
    *,
    file_uuid: str,
    stage1_key_id: str,
    stage1_public_key: RSAPublicKey,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Stage1Result:
    """Module D: Stage 1 hybrid streaming encryption."""
    dek_1 = os.urandom(32)
    base_nonce_1 = os.urandom(12)
    wrapped_dek_1 = wrap_aes_key(dek_1, stage1_public_key)

    dest_stage1_path.parent.mkdir(parents=True, exist_ok=True)
    with source_path.open("rb") as fin, dest_stage1_path.open("wb") as fout:
        chunk_count, tag_b64 = _encrypt_stream(
            fin,
            fout,
            dek=dek_1,
            base_nonce=base_nonce_1,
            binding_id=file_uuid,
            chunk_size=chunk_size,
        )

    return Stage1Result(
        ciphertext_path=dest_stage1_path,
        key_id=stage1_key_id,
        algorithm="AES-256-GCM+RSA-4096-OAEP",
        nonce_b64=base64.b64encode(base_nonce_1).decode("ascii"),
        wrapped_dek_b64=base64.b64encode(wrapped_dek_1).decode("ascii"),
        tag_b64=tag_b64,
        chunk_size=chunk_size,
        chunk_count=chunk_count,
        encrypted_at=datetime.now(timezone.utc).replace(tzinfo=None),
    )


def encrypt_stage2(
    stage1: Stage1Result,
    verified_metadata: dict,
    dest_package_path: Path,
    *,
    package_uuid: str,
    stage2_key_id: str,
    stage2_public_key: RSAPublicKey,
    work_dir: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Stage2Result:
    """Module F: Stage 2 hybrid streaming encryption over (Stage 1 ciphertext + Verified Metadata)."""
    metadata_bytes = json.dumps(verified_metadata, sort_keys=True).encode("utf-8")
    metadata_sha256 = hashlib.sha256(metadata_bytes).hexdigest()

    inner_envelope = {
        "verified_metadata": verified_metadata,
        "stage1_crypto": {
            "file_id": verified_metadata["file_id"],
            "key_id": stage1.key_id,
            "algorithm": stage1.algorithm,
            "nonce_b64": stage1.nonce_b64,
            "wrapped_dek_b64": stage1.wrapped_dek_b64,
            "tag_b64": stage1.tag_b64,
            "chunk_size": stage1.chunk_size,
            "chunk_count": stage1.chunk_count,
        },
    }
    envelope_bytes = json.dumps(inner_envelope, sort_keys=True).encode("utf-8")

    # Assemble unencrypted-outer / encrypted-inner temporary package stream
    work_dir.mkdir(parents=True, exist_ok=True)
    plain_pkg_tmp = work_dir / f"{package_uuid}.inner.tmp"
    try:
        with plain_pkg_tmp.open("wb") as fpkg:
            fpkg.write(struct.pack(">I", len(envelope_bytes)))
            fpkg.write(envelope_bytes)
            with stage1.ciphertext_path.open("rb") as fs1:
                while True:
                    buf = fs1.read(chunk_size)
                    if not buf:
                        break
                    fpkg.write(buf)

        dek_2 = os.urandom(32)
        base_nonce_2 = os.urandom(12)
        wrapped_dek_2 = wrap_aes_key(dek_2, stage2_public_key)

        dest_package_path.parent.mkdir(parents=True, exist_ok=True)
        with plain_pkg_tmp.open("rb") as fin, dest_package_path.open("wb") as fout:
            chunk_count, tag_b64 = _encrypt_stream(
                fin,
                fout,
                dek=dek_2,
                base_nonce=base_nonce_2,
                binding_id=package_uuid,
                chunk_size=chunk_size,
            )
    finally:
        if plain_pkg_tmp.exists():
            plain_pkg_tmp.unlink()

    pkg_hash = hashlib.sha256()
    pkg_size = 0
    with dest_package_path.open("rb") as f:
        while True:
            buf = f.read(chunk_size)
            if not buf:
                break
            pkg_size += len(buf)
            pkg_hash.update(buf)

    return Stage2Result(
        package_path=dest_package_path,
        package_uuid=package_uuid,
        key_id=stage2_key_id,
        algorithm="AES-256-GCM+RSA-4096-OAEP",
        nonce_b64=base64.b64encode(base_nonce_2).decode("ascii"),
        wrapped_dek_b64=base64.b64encode(wrapped_dek_2).decode("ascii"),
        tag_b64=tag_b64,
        chunk_size=chunk_size,
        chunk_count=chunk_count,
        encrypted_at=datetime.now(timezone.utc).replace(tzinfo=None),
        verified_metadata_sha256=metadata_sha256,
        package_size_bytes=pkg_size,
        package_sha256=pkg_hash.hexdigest(),
    )


def decrypt_stage2_outer(
    encrypted_package_path: Path,
    out_inner_pkg_path: Path,
    *,
    package_uuid: str,
    stage2_nonce_b64: str,
    stage2_wrapped_dek_b64: str,
    stage2_chunk_count: int,
    stage2_private_key: RSAPrivateKey,
) -> tuple[dict, Path]:
    """Program 2 Module D: Decrypt outer (Stage 2) layer and extract inner envelope + Stage 1 file."""
    wrapped_dek_2 = base64.b64decode(stage2_wrapped_dek_b64)
    base_nonce_2 = base64.b64decode(stage2_nonce_b64)
    dek_2 = unwrap_aes_key(wrapped_dek_2, stage2_private_key)

    out_inner_pkg_path.parent.mkdir(parents=True, exist_ok=True)
    with encrypted_package_path.open("rb") as fin, out_inner_pkg_path.open("wb") as fout:
        _decrypt_stream(
            fin,
            fout,
            dek=dek_2,
            base_nonce=base_nonce_2,
            binding_id=package_uuid,
            expected_chunk_count=stage2_chunk_count,
        )

    stage1_only_path = out_inner_pkg_path.with_suffix(".s1.tmp")
    with out_inner_pkg_path.open("rb") as fpkg:
        len_bytes = fpkg.read(4)
        if len(len_bytes) != 4:
            raise ValueError("Corrupted inner package: missing envelope length.")
        (env_len,) = struct.unpack(">I", len_bytes)
        env_raw = fpkg.read(env_len)
        if len(env_raw) != env_len:
            raise ValueError("Corrupted inner package: truncated envelope.")
        envelope = json.loads(env_raw.decode("utf-8"))
        with stage1_only_path.open("wb") as fs1:
            while True:
                buf = fpkg.read(DEFAULT_CHUNK_SIZE)
                if not buf:
                    break
                fs1.write(buf)

    return envelope, stage1_only_path


def decrypt_stage1_inner(
    stage1_path: Path,
    out_plaintext_path: Path,
    *,
    file_uuid: str,
    stage1_nonce_b64: str,
    stage1_wrapped_dek_b64: str,
    stage1_chunk_count: int,
    stage1_private_key: RSAPrivateKey,
) -> None:
    """Program 2 Module E: Decrypt inner (Stage 1) layer to produce original plaintext."""
    wrapped_dek_1 = base64.b64decode(stage1_wrapped_dek_b64)
    base_nonce_1 = base64.b64decode(stage1_nonce_b64)
    dek_1 = unwrap_aes_key(wrapped_dek_1, stage1_private_key)

    out_plaintext_path.parent.mkdir(parents=True, exist_ok=True)
    with stage1_path.open("rb") as fin, out_plaintext_path.open("wb") as fout:
        _decrypt_stream(
            fin,
            fout,
            dek=dek_1,
            base_nonce=base_nonce_1,
            binding_id=file_uuid,
            expected_chunk_count=stage1_chunk_count,
        )
