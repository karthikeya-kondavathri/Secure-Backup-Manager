# SBEM Cryptographic Keys Directory

- `public/` contains RSA-4096 public keys (`client_public.pem`, `abm_public.pem`) used by **Program 1 (Backup & Encryption Manager)** to wrap AES-256-GCM data encryption keys.
- `private/` contains passphrase-protected RSA-4096 private keys (`client_private.pem`, `abm_private.pem`) used ONLY by **Program 2 (Emergency Recovery Manager)**.

## Security Rules
1. **NEVER** commit `keys/private/` or any `.pem` private key to Git.
2. Private keys must be protected with strong passphrases and stored offline/separately from backup storage in production.
3. Private keys are NEVER stored in the database or logged.
4. Run `python scripts/generate_test_keys.py` to generate a fresh 4096-bit RSA keypair set for testing.
