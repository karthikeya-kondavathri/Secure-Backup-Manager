# Emergency Recovery Workflow (Program 2)

1. Recovery Officer authenticates (`RECOVERY_OFFICER` or `ADMIN` role).
2. Officer selects a backup version and provides:
   - Incident Reference Number
   - Emergency Reason
   - Recovery Approval Authority
3. **Layer 2 Decryption**: ABM Private Key + passphrase unwraps Layer 2 AES key, verifies AES-GCM tag, and extracts `layer1_package.enc` + `metadata.json`. `metadata_sha256` is verified.
4. **Selective File Choice**: Officer searches/filters `metadata.json` and selects only required files.
5. **Layer 1 Decryption**: Client Private Key + passphrase unwraps Layer 1 AES key, verifies AES-GCM tag, and recovers `stage1_backup.zip`.
6. **Selective Extraction & Verification**: Only selected entries are extracted to an isolated staging directory, SHA-256 verified against `metadata.json`, and copied safely to the destination. Temporary plaintext files are securely wiped. The original `sbem_backup.zip.enc` remains untouched.
