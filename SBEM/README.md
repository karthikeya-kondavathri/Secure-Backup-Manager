# SBEM – Secure Backup Encryption Manager

Automated, Verified, Double-Layer Encrypted Backup System built with **Python 3.11+**, **Cryptography (AES-256-GCM + RSA-4096-OAEP)**, and **Paramiko SFTP**.

All workflow, verification, encryption, transfer, alert, and audit logs are written directly as structured JSON logs inside `secure_storage/backup_logs/` (no database server required).

## Architecture (Exact Infographic Flow)

1. **Source Server (Production Server)**: Read-only discovery of `.pdf`, `.docx`, `.xlsx`, `.jpg`, `.zip`, `.csv`, etc.
2. **Stage 1 – File-Level Security**:
   - **File Verification** (integrity, magic-byte file type, SHA-256 hash, Authorized File Manifest / FIM, malware scan)
   - **File Corrupted / Rejected?** → `Yes` → **Stop Backup (Do Not Backup)** (`stop_on_corrupted_file: true`)
   - `No` → **Generate `metadata.json`** → **Create `stage1_backup.zip`**
3. **Stage 2 – Double-Layer Encryption**:
   - **Layer 1 (Client Public Key)**: Encrypt `stage1_backup.zip` → `layer1_package.enc`
   - **Layer 2 (ABM Public Key)**: Encrypt `[layer1_package.enc + metadata.json]` → `sbem_backup.zip.enc`
4. **Secure Storage (`secure_storage/`)**:
   - `backups/<backup_id>/sbem_backup.zip.enc` (versioned, timestamped, immutable/tamper-resistant)
   - `backup_logs/` (structured JSON logs: `backup_YYYY-MM-DD.log`, `verification.log`, `encryption.log`, `transfer.log`, `alerts.log`, `audit.log`)

## Usage

1. **Initialize RSA-4096 keys, storage, and sample data** (one-time):
   ```powershell
   backend\.venv\Scripts\python.exe scripts\generate_test_keys.py
   backend\.venv\Scripts\python.exe scripts\initialize_storage.py
   backend\.venv\Scripts\python.exe scripts\seed_sample_data.py
   ```

2. **Run Backup & Double-Layer Encryption**:
   ```powershell
   backend\.venv\Scripts\python.exe scripts\program1_backup.py
   ```

3. **Run Automated Tests**:
   ```powershell
   backend\.venv\Scripts\pytest.exe backend\tests\test_sbem_e2e.py -v
   ```
