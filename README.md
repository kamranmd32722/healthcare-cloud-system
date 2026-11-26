# MedVault Cloud — Healthcare Record System using Cloud Storage

A production-style Healthcare Record System featuring Role-Based Access Control (RBAC), JWT authentication, AWS S3 `AES256` server-side encryption with 5-minute presigned URLs, and an automatic Fernet AES local encrypted vault fallback (`backend/encrypted_vault/`).

## Architecture

- **Backend (`backend/app.py`)**: Flask + SQLite + PyJWT + Boto3 + Cryptography (Fernet).
- **Frontend (`frontend/index.html`, `frontend/style.css`, `frontend/app.js`)**: Responsive clinical dashboard served directly by Flask on `http://127.0.0.1:5000`.
- **Storage Modes**:
  - **AWS S3 (`ServerSideEncryption='AES256'`)**: Used automatically when `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `S3_BUCKET_NAME` are configured in `.env`. Viewing generates 5-minute (`ExpiresIn=300`) presigned URLs.
  - **Automatic Local Encrypted Vault (`backend/encrypted_vault/`)**: Used automatically when AWS keys are not configured (or S3 is unreachable). Encrypts medical files with Fernet AES before saving to disk and decrypts in memory only for authorized users.
- **Google Identity Services OAuth 2.0**: Supports `Sign in with Google` (`POST /api/auth/google`) with first-time Patient/Doctor role selection. Replace `YOUR_GOOGLE_CLIENT_ID` in `frontend/app.js` (or set `GOOGLE_CLIENT_ID` in `.env`) with your Google OAuth 2.0 Web Client ID.
- **HIPAA-Style Audit Trail (`GET /api/audit-logs`)**: Logs every report view, download, diagnosis update, and AI summary with viewer name, email, role, action, IP address, and UTC timestamp.
- **AI Medical Report Summarizer (`POST /api/records/<id>/summarize`)**: Extracts PDF text with `pypdf` and summarizes PDF/image reports using Google Gemini (`GEMINI_API_KEY` in `.env`), with an automatic Smart Local Fallback when no API key is set.

## Quick Start

```powershell
# 1. Create virtual environment & install dependencies
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt

# 2. (Optional) Configure environment variables for AWS S3
Copy-Item .env.example .env

# 3. Start the Flask server
.\.venv\Scripts\python.exe backend\app.py
```

Open `http://127.0.0.1:5000` in your browser.

## Deploy on Render.com (1-Click Blueprint)

This repository includes [render.yaml](render.yaml) configured for a free Python web service:
- **Build Command**: `pip install -r requirements.txt`
- **Start Command**: `gunicorn --chdir backend app:app`
- **Auto-generated Environment Variable**: `JWT_SECRET`
- **Optional Environment Variables**: Set `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, `S3_BUCKET_NAME`, `GOOGLE_CLIENT_ID`, and `GEMINI_API_KEY` in the Render dashboard.
