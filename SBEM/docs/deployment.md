# Key Management & Deployment Guide

## Key Management
- **Public Keys (`keys/public/`)**: Used by Program 1 during backup encryption. Validated to be RSA >= 4096 bits before every encryption.
- **Private Keys (`keys/private/`)**: Used exclusively by Program 2 during Emergency Recovery. Protected with strong passphrases (PKCS#8) and excluded from Git via `.gitignore`.
- Private keys and passphrases are never stored in MySQL or written to logs.

## Deployment (Windows / XAMPP MySQL)
- Ensure MySQL is running (XAMPP MySQL on port `3307` by default, or set `SBEM_DB_PORT=3306` / `SBEM_DB_PASSWORD`).
- Run `scripts/setup_database.py` to create `sbem_db` and seed tables.
- Run `uvicorn app.main:app --host 127.0.0.1 --port 8000` in `backend/`.
- Build or serve `frontend/` (`npm run build` produces production static assets in `frontend/dist/`).
