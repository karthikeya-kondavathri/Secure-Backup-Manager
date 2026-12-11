"""Generate RSA-4096 keypairs for Client and ABM with passphrase-protected private keys."""
from __future__ import annotations

import argparse
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def generate_rsa_4096_keypair(
    public_path: Path,
    private_path: Path,
    passphrase: str,
    overwrite: bool = False,
) -> None:
    if not overwrite and (public_path.exists() or private_path.exists()):
        print(f"[KEYS] Skipping existing keypair: {public_path.name} / {private_path.name}")
        return

    public_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.parent.mkdir(parents=True, exist_ok=True)

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=4096,
    )
    encryption_algo = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption_algo,
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    private_path.write_bytes(private_pem)
    public_path.write_bytes(public_pem)
    try:
        os.chmod(private_path, 0o600)
    except OSError:
        pass
    print(f"[KEYS] Generated RSA-4096 keypair: {public_path} & {private_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate RSA-4096 keypairs for SBEM.")
    parser.add_argument("--client-passphrase", default="ClientKey@SBEM2026!", help="Passphrase for Client private key")
    parser.add_argument("--abm-passphrase", default="ABMKey@SBEM2026!", help="Passphrase for ABM private key")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing keys")
    args = parser.parse_args()

    pub_dir = PROJECT_ROOT / "keys" / "public"
    priv_dir = PROJECT_ROOT / "keys" / "private"

    generate_rsa_4096_keypair(
        pub_dir / "client_public.pem",
        priv_dir / "client_private.pem",
        args.client_passphrase,
        overwrite=args.overwrite,
    )
    generate_rsa_4096_keypair(
        pub_dir / "abm_public.pem",
        priv_dir / "abm_private.pem",
        args.abm_passphrase,
        overwrite=args.overwrite,
    )
    print("[KEYS] Key generation complete. Keep keys/private/ offline and never commit to Git.")


if __name__ == "__main__":
    main()
