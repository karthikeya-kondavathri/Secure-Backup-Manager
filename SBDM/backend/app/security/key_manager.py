"""RSA-4096 Key Management for Stage 1 & Stage 2 Encryption Layers.

Security guarantees:
- Separate RSA-4096 keypairs for STAGE_1 and STAGE_2 (independent trust boundaries).
- Private keys are encrypted at rest using PKCS#8 PBES2 (BestAvailableEncryption).
- Program 1 only ever loads public keys.
- Private keys are loaded exclusively by Program 2 during explicit emergency recovery.
- Database `encryption_keys` table stores ONLY public keys, key IDs, fingerprints, and status.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.models.models import EncryptionKey

LayerType = Literal["STAGE_1", "STAGE_2"]


def compute_public_key_fingerprint(public_pem: bytes) -> str:
    return hashlib.sha256(public_pem).hexdigest()


class KeyManager:
    def __init__(self, keys_dir: Optional[Path] = None) -> None:
        settings = get_settings()
        self.keys_dir = Path(keys_dir or settings.KEYS_DIR)
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.keys_dir / "key_manifest.json"

    def _key_paths(self, layer: LayerType) -> tuple[Path, Path]:
        prefix = "stage1" if layer == "STAGE_1" else "stage2"
        return (
            self.keys_dir / f"{prefix}_public.pem",
            self.keys_dir / f"{prefix}_private.enc.pem",
        )

    def _load_manifest(self) -> dict:
        if self.manifest_path.exists():
            return json.loads(self.manifest_path.read_text(encoding="utf-8"))
        return {"keys": []}

    def _save_manifest(self, manifest: dict) -> None:
        self.manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    def generate_keypair(
        self,
        layer: LayerType,
        passphrase: str,
        key_size: int = 4096,
        db: Optional[Session] = None,
    ) -> dict:
        if not passphrase or len(passphrase) < 12:
            raise ValueError("Private key passphrase must be at least 12 characters.")

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        public_key = private_key.public_key()

        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        encrypted_private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
        )

        pub_path, priv_path = self._key_paths(layer)
        pub_path.write_bytes(public_pem)
        priv_path.write_bytes(encrypted_private_pem)

        fingerprint = compute_public_key_fingerprint(public_pem)
        manifest = self._load_manifest()

        # Mark previous active key for this layer as ROTATED
        prev_versions = [k["version"] for k in manifest["keys"] if k["layer"] == layer]
        next_version = (max(prev_versions) + 1) if prev_versions else 1
        now_iso = datetime.now(timezone.utc).isoformat()
        for k in manifest["keys"]:
            if k["layer"] == layer and k["status"] == "ACTIVE":
                k["status"] = "ROTATED"
                k["rotated_at"] = now_iso

        key_id = f"{layer.lower()}-v{next_version}-{uuid.uuid4().hex[:8]}"
        entry = {
            "key_id": key_id,
            "layer": layer,
            "algorithm": f"RSA-{key_size}-OAEP-SHA256",
            "fingerprint_sha256": fingerprint,
            "version": next_version,
            "status": "ACTIVE",
            "created_at": now_iso,
        }
        manifest["keys"].append(entry)
        self._save_manifest(manifest)

        if db is not None:
            now_dt = datetime.now(timezone.utc).replace(tzinfo=None)
            for existing in (
                db.query(EncryptionKey)
                .filter(EncryptionKey.layer == layer, EncryptionKey.status == "ACTIVE")
                .all()
            ):
                existing.status = "ROTATED"
                existing.rotated_at = now_dt
            db.add(
                EncryptionKey(
                    key_id=key_id,
                    layer=layer,
                    algorithm=entry["algorithm"],
                    public_key_pem=public_pem.decode("utf-8"),
                    fingerprint_sha256=fingerprint,
                    version=next_version,
                    status="ACTIVE",
                )
            )
            db.commit()

        return entry

    def get_active_key_info(self, layer: LayerType) -> dict:
        manifest = self._load_manifest()
        for k in reversed(manifest["keys"]):
            if k["layer"] == layer and k["status"] == "ACTIVE":
                return k
        raise FileNotFoundError(f"No active {layer} key found in {self.manifest_path}")

    def load_public_key(self, layer: LayerType) -> tuple[str, RSAPublicKey]:
        info = self.get_active_key_info(layer)
        pub_path, _ = self._key_paths(layer)
        if not pub_path.exists():
            raise FileNotFoundError(f"Public key missing: {pub_path}")
        pub_key = serialization.load_pem_public_key(pub_path.read_bytes())
        if not isinstance(pub_key, RSAPublicKey):
            raise TypeError("Expected RSA public key.")
        return info["key_id"], pub_key

    def load_private_key(self, layer: LayerType, passphrase: str) -> RSAPrivateKey:
        if not passphrase:
            raise ValueError("Passphrase is required to unlock private key.")
        _, priv_path = self._key_paths(layer)
        if not priv_path.exists():
            raise FileNotFoundError(f"Encrypted private key missing: {priv_path}")
        try:
            priv_key = serialization.load_pem_private_key(
                priv_path.read_bytes(),
                password=passphrase.encode("utf-8"),
            )
        except Exception as exc:
            raise ValueError(f"Failed to unlock {layer} private key: invalid passphrase or corrupted key.") from exc
        if not isinstance(priv_key, RSAPrivateKey):
            raise TypeError("Expected RSA private key.")
        return priv_key

    def revoke_key(self, key_id: str, db: Optional[Session] = None) -> dict:
        manifest = self._load_manifest()
        now_iso = datetime.now(timezone.utc).isoformat()
        target = None
        for k in manifest["keys"]:
            if k["key_id"] == key_id:
                k["status"] = "REVOKED"
                k["revoked_at"] = now_iso
                target = k
                break
        if target is None:
            raise KeyError(f"Key ID not found: {key_id}")
        self._save_manifest(manifest)

        if db is not None:
            row = db.query(EncryptionKey).filter(EncryptionKey.key_id == key_id).first()
            if row:
                row.status = "REVOKED"
                row.revoked_at = datetime.now(timezone.utc).replace(tzinfo=None)
                db.commit()
        return target
