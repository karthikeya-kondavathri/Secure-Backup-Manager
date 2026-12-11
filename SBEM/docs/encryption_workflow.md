# Double-Layer Encryption Workflow

1. **Stage 1 Validation**: `stage1_backup.zip` and `metadata.json` are validated (ZIP CRC + per-file SHA-256).
2. **Layer 1 (Client Public Key)**:
   - Generate random 256-bit AES key + 96-bit nonce.
   - Encrypt `stage1_backup.zip` using streaming AES-256-GCM (header authenticated as AAD).
   - Wrap AES key with Client RSA-4096 Public Key (`OAEP-SHA256`).
   - Securely delete temporary `stage1_backup.zip`.
3. **Layer 2 (ABM Public Key)**:
   - Pack `layer1_package.enc` + `metadata.json` into an inner container.
   - Generate independent 256-bit AES key + 96-bit nonce.
   - Encrypt inner container using streaming AES-256-GCM.
   - Wrap AES key with ABM RSA-4096 Public Key (`OAEP-SHA256`).
   - Output `sbem_backup.zip.enc` and atomically publish to `secure_storage/backups/<backup_id>/`.
