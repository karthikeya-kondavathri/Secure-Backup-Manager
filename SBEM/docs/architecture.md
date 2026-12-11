# SBEM System Architecture

```
Source Server (Read-Only)
  └─> FileDiscoveryEngine (scanner/discovery.py)
        └─> FileVerificationEngine (verification/verifier.py)
              ├─ Magic-Byte Signature Check (utils/file_signatures.py)
              ├─ Authorized File Manifest / FIM (manifest/fim.py)
              └─ Malware Scanner (malware/scanner.py)
                    └─> [VERIFIED ONLY] MetadataGenerator + ZipPackagingEngine
                          └─> Layer 1: Client Public Key (RSA-4096-OAEP + AES-256-GCM)
                                └─> Layer 2: ABM Public Key (RSA-4096-OAEP + AES-256-GCM)
                                      └─> SecureStorageService + SFTPStorageClient
```

- **Database (`sbem_db` on MySQL)**: Stores operational metadata, job status, file verification results, encryption records, storage records, workflow logs, security alerts, recovery requests, and audit logs. Private keys and plaintext backup contents are **never** stored in the database.
