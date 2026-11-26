import io
import logging
import mimetypes
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

import boto3
import jwt
from botocore.exceptions import BotoCoreError, ClientError
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv
from flask import Flask, g, jsonify, request, send_file, send_from_directory
from flask_cors import CORS
from google import genai
from google.auth.transport import requests as google_requests
from google.genai import types as genai_types
from google.oauth2 import id_token as google_id_token
from pypdf import PdfReader
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

# ---------------------------------------------------------------------------
# Paths & Environment Configuration
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"
DB_PATH = BASE_DIR / "healthcare.db"
VAULT_DIR = BASE_DIR / "encrypted_vault"
VAULT_KEY_FILE = BASE_DIR / ".vault.key"

load_dotenv(PROJECT_ROOT / ".env")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("healthcare-backend")

ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg"}
ALLOWED_MIME_TYPES = {
    "pdf": "application/pdf",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
}
MAX_CONTENT_BYTES = 10 * 1024 * 1024  # 10 MB upload limit
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_BYTES
CORS(app)

JWT_SECRET_KEY = (
    os.getenv("JWT_SECRET_KEY")
    or os.getenv("JWT_SECRET")
    or "dev-healthcare-jwt-secret-change-in-production"
)
JWT_ALGORITHM = "HS256"
JWT_EXPIRATION_HOURS = int(os.getenv("JWT_EXPIRATION_HOURS", "24"))


# ---------------------------------------------------------------------------
# Encryption & Storage Helpers (AWS S3 SSE-AES256 + Local Fernet Vault)
# ---------------------------------------------------------------------------
def get_fernet() -> Fernet:
    """Return a persistent Fernet cipher for the local encrypted vault."""
    env_key = os.getenv("VAULT_ENCRYPTION_KEY", "").strip()
    if env_key:
        return Fernet(env_key.encode("utf-8"))

    VAULT_DIR.mkdir(parents=True, exist_ok=True)
    if VAULT_KEY_FILE.exists():
        key = VAULT_KEY_FILE.read_bytes().strip()
    else:
        key = Fernet.generate_key()
        VAULT_KEY_FILE.write_bytes(key)
        logger.info("Generated persistent local vault encryption key at %s", VAULT_KEY_FILE)
    return Fernet(key)


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    return not lowered or lowered.startswith("your_") or lowered.startswith("your-") or lowered.startswith("replace-")


def is_s3_configured() -> bool:
    """Check whether AWS S3 credentials and bucket name are configured."""
    storage_mode = os.getenv("STORAGE_MODE", "auto").strip().lower()
    if storage_mode == "local":
        return False

    access_key = os.getenv("AWS_ACCESS_KEY_ID", "")
    secret_key = os.getenv("AWS_SECRET_ACCESS_KEY", "")
    bucket = os.getenv("S3_BUCKET_NAME", "")
    return not (
        _is_placeholder(access_key)
        or _is_placeholder(secret_key)
        or _is_placeholder(bucket)
    )


def get_s3_client():
    """Create a configured boto3 S3 client."""
    return boto3.client(
        "s3",
        aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
        region_name=os.getenv("AWS_REGION", "us-east-1"),
    )


def _resolve_vault_path(s3_key: str) -> Path:
    """Resolve a vault file path safely inside VAULT_DIR."""
    VAULT_DIR.mkdir(parents=True, exist_ok=True)
    safe_rel = Path(f"{s3_key}.enc")
    target = (VAULT_DIR / safe_rel).resolve()
    vault_root = VAULT_DIR.resolve()
    if vault_root not in target.parents:
        raise ValueError("Invalid storage key path.")
    target.parent.mkdir(parents=True, exist_ok=True)
    return target


def store_medical_file(
    file_bytes: bytes, original_filename: str, content_type: str, patient_id: int
) -> tuple[str, str]:
    """
    Store a medical document in AWS S3 with AES-256 server-side encryption,
    automatically falling back to the Fernet-encrypted local vault when S3 is
    unconfigured or unreachable.
    """
    safe_name = secure_filename(original_filename) or "medical_report"
    s3_key = f"records/patient_{patient_id}/{uuid.uuid4().hex}_{safe_name}"

    if is_s3_configured():
        bucket = os.getenv("S3_BUCKET_NAME", "").strip()
        try:
            s3 = get_s3_client()
            s3.put_object(
                Bucket=bucket,
                Key=s3_key,
                Body=file_bytes,
                ServerSideEncryption="AES256",
                ContentType=content_type,
            )
            logger.info("Uploaded encrypted record to S3: s3://%s/%s", bucket, s3_key)
            return s3_key, "AWS-S3-AES256"
        except (BotoCoreError, ClientError, Exception) as exc:
            logger.warning(
                "AWS S3 upload failed (%s); falling back to local encrypted vault.",
                exc,
            )

    fernet = get_fernet()
    encrypted_bytes = fernet.encrypt(file_bytes)
    vault_path = _resolve_vault_path(s3_key)
    vault_path.write_bytes(encrypted_bytes)
    logger.info("Stored Fernet-encrypted record in local vault: %s", vault_path)
    return s3_key, "LOCAL-FERNET-AES"


# ---------------------------------------------------------------------------
# SQLite Database Setup & Helpers
# ---------------------------------------------------------------------------
def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Initialize required SQLite tables for users and medical records."""
    VAULT_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('patient', 'doctor'))
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                patient_id INTEGER NOT NULL,
                patient_name TEXT NOT NULL,
                doctor_email TEXT NOT NULL,
                title TEXT NOT NULL,
                diagnosis TEXT DEFAULT '',
                ai_summary TEXT DEFAULT '',
                s3_key TEXT NOT NULL,
                encryption_type TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (patient_id) REFERENCES users(id)
            )
            """
        )
        # Ensure ai_summary column exists when upgrading an existing SQLite database
        cols = {
            row[1]
            for row in conn.execute("PRAGMA table_info(records)").fetchall()
        }
        if "ai_summary" not in cols:
            conn.execute("ALTER TABLE records ADD COLUMN ai_summary TEXT DEFAULT ''")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_id INTEGER NOT NULL,
                record_title TEXT NOT NULL,
                viewer_name TEXT NOT NULL,
                viewer_email TEXT NOT NULL,
                viewer_role TEXT NOT NULL,
                action TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (record_id) REFERENCES records(id)
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# JWT Authentication & RBAC Decorators
# ---------------------------------------------------------------------------
def create_jwt_token(user_row: sqlite3.Row) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_row["id"]),
        "user_id": user_row["id"],
        "name": user_row["name"],
        "email": user_row["email"],
        "role": user_row["role"],
        "iat": now,
        "exp": now + timedelta(hours=JWT_EXPIRATION_HOURS),
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Authorization Bearer token required."}), 401

        token = auth_header.split(" ", 1)[1].strip()
        try:
            payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Session token has expired. Please log in again."}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid authentication token."}), 401

        db = get_db()
        user = db.execute(
            "SELECT id, name, email, role FROM users WHERE id = ?",
            (payload.get("user_id"),),
        ).fetchone()
        if user is None:
            return jsonify({"error": "Authenticated user account no longer exists."}), 401

        g.current_user = dict(user)
        return fn(*args, **kwargs)

    return wrapper


def require_role(*allowed_roles: str):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if not user or user.get("role") not in allowed_roles:
                return (
                    jsonify(
                        {
                            "error": (
                                f"Access denied. This action requires role: "
                                f"{', '.join(allowed_roles)}."
                            )
                        }
                    ),
                    403,
                )
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def serialize_record(row: sqlite3.Row) -> dict:
    filename = Path(row["s3_key"]).name
    # Strip leading 32-char uuid hex + underscore if present for cleaner display
    parts = filename.split("_", 1)
    display_filename = parts[1] if len(parts) == 2 and len(parts[0]) == 32 else filename
    row_keys = row.keys()
    return {
        "id": row["id"],
        "patient_id": row["patient_id"],
        "patient_name": row["patient_name"],
        "doctor_email": row["doctor_email"],
        "title": row["title"],
        "diagnosis": row["diagnosis"] or "",
        "ai_summary": row["ai_summary"] or "" if "ai_summary" in row_keys else "",
        "s3_key": row["s3_key"],
        "filename": display_filename,
        "encryption_type": row["encryption_type"],
        "created_at": row["created_at"],
    }


def get_client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


def log_access(
    db: sqlite3.Connection,
    record: sqlite3.Row,
    current_user: dict,
    action: str,
) -> None:
    """Record an immutable HIPAA-style audit entry for report access or modification."""
    db.execute(
        """
        INSERT INTO access_logs (
            record_id, record_title, viewer_name, viewer_email,
            viewer_role, action, ip_address, timestamp
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record["id"],
            record["title"],
            current_user["name"],
            current_user["email"],
            current_user["role"],
            action,
            get_client_ip(),
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    db.commit()


def fetch_record_bytes(record: sqlite3.Row) -> tuple[bytes, str, str]:
    """Retrieve decrypted bytes, display filename, and MIME type for a medical record."""
    serialized = serialize_record(record)
    filename = serialized["filename"]
    ext = Path(filename).suffix.lstrip(".").lower()
    mimetype = ALLOWED_MIME_TYPES.get(
        ext, mimetypes.guess_type(filename)[0] or "application/octet-stream"
    )

    if record["encryption_type"] == "AWS-S3-AES256" and is_s3_configured():
        bucket = os.getenv("S3_BUCKET_NAME", "").strip()
        s3 = get_s3_client()
        obj = s3.get_object(Bucket=bucket, Key=record["s3_key"])
        return obj["Body"].read(), filename, mimetype

    vault_path = _resolve_vault_path(record["s3_key"])
    if not vault_path.exists():
        raise FileNotFoundError("Encrypted file missing from local vault.")
    fernet = get_fernet()
    return fernet.decrypt(vault_path.read_bytes()), filename, mimetype


def extract_pdf_text(file_bytes: bytes) -> str:
    """Extract readable text from a PDF document using pypdf."""
    try:
        reader = PdfReader(io.BytesIO(file_bytes))
        pages_text = [(page.extract_text() or "").strip() for page in reader.pages]
        return "\n".join(text for text in pages_text if text).strip()
    except Exception as exc:
        logger.warning("PDF text extraction failed: %s", exc)
        return ""


def _build_smart_fallback_summary(
    record: sqlite3.Row,
    extracted_text: str,
    filename: str,
    mimetype: str,
) -> str:
    """Generate a structured patient-friendly summary without external LLM calls."""
    title = record["title"]
    diagnosis = (record["diagnosis"] or "").strip()

    if mimetype == "application/pdf" and extracted_text:
        lines = [line.strip() for line in extracted_text.splitlines() if line.strip()]
        abnormal_pattern = re.compile(
            r"\b(high|low|abnormal|elevated|positive|critical|borderline|deficient|outside|flag)\b",
            re.IGNORECASE,
        )
        biomarker_pattern = re.compile(
            r"\b(hemoglobin|hgb|wbc|rbc|platelet|glucose|hba1c|cholesterol|ldl|hdl|triglycerides|creatinine|tsh|alt|ast|vitamin\s*d|bp|blood\s*pressure)\b",
            re.IGNORECASE,
        )

        flagged_lines = [line for line in lines if abnormal_pattern.search(line)][:6]
        metric_lines = [
            line
            for line in lines
            if biomarker_pattern.search(line) and line not in flagged_lines
        ][:6]

        overview = (
            f"Automated clinical text scan of \"{title}\" ({filename}) extracted "
            f"{len(lines)} lines across the uploaded PDF report."
        )
        key_findings = metric_lines or lines[:5]
        findings_block = "\n".join(f"- {item}" for item in key_findings)
        if flagged_lines:
            abnormal_block = "\n".join(f"- {item}" for item in flagged_lines)
        else:
            abnormal_block = "- No explicit HIGH/LOW/ABNORMAL flags were detected in the extracted PDF text."
    elif mimetype.startswith("image/"):
        overview = (
            f"\"{title}\" ({filename}) is an encrypted medical image scan ({mimetype}). "
            "Visual OCR/radiology interpretation requires a configured GEMINI_API_KEY."
        )
        findings_block = (
            f"- Encrypted file verified in storage ({record['encryption_type']}).\n"
            f"- Assigned Physician: {record['doctor_email']}"
        )
        abnormal_block = "- Pending multimodal Gemini analysis or physician visual review."
    else:
        overview = (
            f"\"{title}\" ({filename}) was parsed, but no selectable PDF text layer was found "
            "(the PDF may be a scanned image)."
        )
        findings_block = (
            f"- Document stored with {record['encryption_type']}.\n"
            f"- Assigned Physician: {record['doctor_email']}"
        )
        abnormal_block = "- Configure GEMINI_API_KEY in .env to summarize scanned PDFs using Gemini multimodal vision."

    diagnosis_note = (
        f"- **Physician Notes:** {diagnosis}"
        if diagnosis
        else "- **Physician Notes:** Pending physician review."
    )

    return (
        f"### Overview\n{overview}\n\n"
        f"### Key Findings\n{findings_block}\n{diagnosis_note}\n\n"
        f"### Highlighted / Abnormal Values\n{abnormal_block}\n\n"
        f"### Next Steps\n"
        f"- Discuss these results with **{record['doctor_email']}** for clinical interpretation.\n"
        f"- *Generated via Smart Local Fallback (set `GEMINI_API_KEY` in `.env` for Google Gemini AI analysis).*"
    )


def generate_ai_summary(
    record: sqlite3.Row,
    file_bytes: bytes,
    mimetype: str,
    extracted_text: str,
) -> tuple[str, str]:
    """Summarize a medical report using Google Gemini API, with smart local fallback."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    filename = serialize_record(record)["filename"]

    if api_key and not _is_placeholder(api_key):
        prompt = (
            "You are a compassionate clinical communication assistant helping a patient "
            "understand their medical report. Analyze the attached medical document and "
            "produce a clear, patient-friendly Markdown summary with these exact sections:\n"
            "### Overview\n"
            "### Key Findings\n"
            "### Highlighted / Abnormal Values\n"
            "### Next Steps\n\n"
            "Keep explanations simple, accurate, and concise. Do not invent measurements not "
            "present in the report. End with a brief reminder to consult their physician."
        )
        if extracted_text:
            prompt += f"\n\nExtracted PDF text for reference:\n{extracted_text[:12000]}"

        try:
            client = genai.Client(api_key=api_key)
            contents = [
                prompt,
                genai_types.Part.from_bytes(data=file_bytes, mime_type=mimetype),
            ]
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=contents,
            )
            summary_text = (getattr(response, "text", "") or "").strip()
            if summary_text:
                return summary_text, "gemini"
        except Exception as exc:
            logger.warning(
                "Gemini API summarization failed (%s); falling back to smart local summary.",
                exc,
            )

    return _build_smart_fallback_summary(record, extracted_text, filename, mimetype), "smart_fallback"


def _validate_file_signature(ext: str, data: bytes) -> bool:
    """Verify file magic bytes match the declared extension."""
    if ext == "pdf":
        return data.startswith(b"%PDF-")
    if ext == "png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in {"jpg", "jpeg"}:
        return data.startswith(b"\xff\xd8\xff")
    return False


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(413)
def handle_file_too_large(_err):
    return jsonify({"error": "File exceeds the 10 MB maximum upload size."}), 413


# ---------------------------------------------------------------------------
# API Endpoints
# ---------------------------------------------------------------------------
def get_valid_google_client_id() -> str | None:
    """Return configured Google OAuth Client ID if valid and not a placeholder."""
    client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    if (
        not client_id
        or _is_placeholder(client_id)
        or not client_id.endswith(".apps.googleusercontent.com")
    ):
        return None
    return client_id


@app.route("/api/health", methods=["GET"])
def health_check():
    storage_mode = "aws_s3" if is_s3_configured() else "local_encrypted_vault"
    google_client_id = get_valid_google_client_id()
    return jsonify(
        {
            "status": "ok",
            "storage_mode": storage_mode,
            "encryption": "AES-256 (AWS S3 SSE)" if storage_mode == "aws_s3" else "AES (Local Fernet Vault)",
            "google_client_id": google_client_id,
            "google_oauth_enabled": bool(google_client_id),
        }
    )


@app.route("/api/config", methods=["GET"])
def public_config():
    """Return frontend-safe runtime configuration (OAuth & storage mode)."""
    google_client_id = get_valid_google_client_id()
    return jsonify(
        {
            "google_oauth_enabled": bool(google_client_id),
            "google_client_id": google_client_id,
            "storage_mode": "aws_s3" if is_s3_configured() else "local_encrypted_vault",
        }
    )


@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    role = (data.get("role") or "").strip().lower()

    if not name or len(name) < 2:
        return jsonify({"error": "Full name must be at least 2 characters."}), 400
    if not EMAIL_REGEX.match(email):
        return jsonify({"error": "Please enter a valid email address."}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400
    if role not in {"patient", "doctor"}:
        return jsonify({"error": "Role must be either 'patient' or 'doctor'."}), 400

    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if existing:
        return jsonify({"error": "An account with this email already exists."}), 409

    password_hash = generate_password_hash(password)
    cursor = db.execute(
        "INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)",
        (name, email, password_hash, role),
    )
    db.commit()

    user = db.execute(
        "SELECT id, name, email, role FROM users WHERE id = ?",
        (cursor.lastrowid,),
    ).fetchone()
    token = create_jwt_token(user)

    return (
        jsonify(
            {
                "message": "Registration successful.",
                "token": token,
                "role": user["role"],
                "name": user["name"],
                "user": dict(user),
            }
        ),
        201,
    )


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    db = get_db()
    user = db.execute(
        "SELECT id, name, email, password_hash, role FROM users WHERE email = ?",
        (email,),
    ).fetchone()
    if user is None or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid email or password."}), 401

    token = create_jwt_token(user)
    user_info = {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "role": user["role"],
    }
    return jsonify(
        {
            "message": "Login successful.",
            "token": token,
            "role": user["role"],
            "name": user["name"],
            "user": user_info,
        }
    )


def _find_or_create_oauth_user(
    db: sqlite3.Connection, display_name: str, email: str, requested_role: str
) -> tuple[sqlite3.Row, bool]:
    """Look up an OAuth user by email or auto-register them with requested_role."""
    user = db.execute(
        "SELECT id, name, email, role FROM users WHERE email = ?",
        (email,),
    ).fetchone()
    if user is not None:
        return user, False

    oauth_placeholder_hash = generate_password_hash(secrets.token_urlsafe(32))
    cursor = db.execute(
        "INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)",
        (display_name, email, oauth_placeholder_hash, requested_role),
    )
    db.commit()
    created = db.execute(
        "SELECT id, name, email, role FROM users WHERE id = ?",
        (cursor.lastrowid,),
    ).fetchone()
    return created, True


@app.route("/api/auth/google", methods=["POST"])
def google_auth():
    """Verify Google Identity Services ID token and sign in or auto-register user."""
    data = request.get_json(silent=True) or {}
    credential = (data.get("credential") or "").strip()
    requested_role = (data.get("role") or "patient").strip().lower()

    if not credential:
        return jsonify({"error": "Google ID credential token is required."}), 400
    if requested_role not in {"patient", "doctor"}:
        return jsonify({"error": "Role must be either 'patient' or 'doctor'."}), 400

    audience = get_valid_google_client_id()

    try:
        id_info = google_id_token.verify_oauth2_token(
            credential,
            google_requests.Request(),
            audience=audience,
        )
    except ValueError as exc:
        logger.warning("Invalid Google ID token: %s", exc)
        return jsonify({"error": "Invalid or expired Google credential."}), 401
    except Exception as exc:
        logger.error("Google token verification failed: %s", exc)
        return jsonify({"error": "Unable to verify Google Sign-In token."}), 502

    email = (id_info.get("email") or "").strip().lower()
    if not email or not id_info.get("email_verified", False):
        return jsonify({"error": "Google account email must be verified."}), 401

    google_name = (id_info.get("name") or email.split("@", 1)[0]).strip()
    db = get_db()
    user, is_new_user = _find_or_create_oauth_user(db, google_name, email, requested_role)

    token = create_jwt_token(user)
    return jsonify(
        {
            "message": (
                "Google account registered and signed in."
                if is_new_user
                else "Google sign-in successful."
            ),
            "is_new_user": is_new_user,
            "token": token,
            "role": user["role"],
            "name": user["name"],
            "user": dict(user),
        }
    )


@app.route("/api/auth/google-demo", methods=["POST"])
def google_demo_auth():
    """
    Instant Google Quick-Login fallback when no real GOOGLE_CLIENT_ID is configured in .env,
    preventing Chrome's Google Identity Services 401 invalid_client error during local demos.
    """
    if get_valid_google_client_id() is not None:
        return (
            jsonify(
                {
                    "error": "Quick-Login demo mode is disabled while live Google OAuth is configured."
                }
            ),
            403,
        )

    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    raw_name = (data.get("name") or "").strip()
    requested_role = (data.get("role") or "patient").strip().lower()

    if not EMAIL_REGEX.match(email):
        return jsonify({"error": "Please enter a valid Gmail or email address."}), 400
    if requested_role not in {"patient", "doctor"}:
        return jsonify({"error": "Role must be either 'patient' or 'doctor'."}), 400

    derived_name = raw_name or " ".join(
        part.capitalize() for part in re.split(r"[._-]+", email.split("@", 1)[0]) if part
    ) or email.split("@", 1)[0]

    db = get_db()
    user, is_new_user = _find_or_create_oauth_user(db, derived_name, email, requested_role)

    token = create_jwt_token(user)
    return jsonify(
        {
            "message": (
                "Google Quick-Login registered and signed in."
                if is_new_user
                else "Google Quick-Login successful."
            ),
            "is_new_user": is_new_user,
            "mode": "google_demo",
            "token": token,
            "role": user["role"],
            "name": user["name"],
            "user": dict(user),
        }
    )


@app.route("/api/doctors", methods=["GET"])
@require_auth
def list_doctors():
    """Return registered doctors so patients can select an assigned doctor easily."""
    db = get_db()
    rows = db.execute(
        "SELECT id, name, email FROM users WHERE role = 'doctor' ORDER BY name ASC"
    ).fetchall()
    return jsonify({"doctors": [dict(r) for r in rows]})


@app.route("/api/records/upload", methods=["POST"])
@require_auth
@require_role("patient")
def upload_record():
    title = (request.form.get("title") or "").strip()
    doctor_email = (request.form.get("doctor_email") or "").strip().lower()
    uploaded_file = request.files.get("file")

    if not title:
        return jsonify({"error": "Report title is required."}), 400
    if not EMAIL_REGEX.match(doctor_email):
        return jsonify({"error": "A valid assigned doctor email is required."}), 400
    if not uploaded_file or not uploaded_file.filename:
        return jsonify({"error": "Please select a PDF, PNG, or JPG file to upload."}), 400

    ext = Path(uploaded_file.filename).suffix.lstrip(".").lower()
    if ext not in ALLOWED_EXTENSIONS:
        return jsonify({"error": "Only PDF, PNG, and JPG/JPEG files are allowed."}), 400

    file_bytes = uploaded_file.read()
    if not file_bytes:
        return jsonify({"error": "Uploaded file is empty."}), 400
    if not _validate_file_signature(ext, file_bytes):
        return (
            jsonify(
                {
                    "error": "File contents do not match a valid PDF, PNG, or JPG document."
                }
            ),
            400,
        )

    content_type = ALLOWED_MIME_TYPES[ext]
    current_user = g.current_user
    s3_key, encryption_type = store_medical_file(
        file_bytes=file_bytes,
        original_filename=uploaded_file.filename,
        content_type=content_type,
        patient_id=current_user["id"],
    )

    created_at = datetime.now(timezone.utc).isoformat()
    db = get_db()
    cursor = db.execute(
        """
        INSERT INTO records (
            patient_id, patient_name, doctor_email, title,
            diagnosis, s3_key, encryption_type, created_at
        )
        VALUES (?, ?, ?, ?, '', ?, ?, ?)
        """,
        (
            current_user["id"],
            current_user["name"],
            doctor_email,
            title,
            s3_key,
            encryption_type,
            created_at,
        ),
    )
    db.commit()

    record = db.execute(
        "SELECT * FROM records WHERE id = ?", (cursor.lastrowid,)
    ).fetchone()
    return (
        jsonify(
            {
                "message": "Medical record encrypted and stored successfully.",
                "record": serialize_record(record),
            }
        ),
        201,
    )


@app.route("/api/records", methods=["GET"])
@require_auth
def get_records():
    current_user = g.current_user
    db = get_db()

    if current_user["role"] == "patient":
        rows = db.execute(
            "SELECT * FROM records WHERE patient_id = ? ORDER BY created_at DESC",
            (current_user["id"],),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM records WHERE LOWER(doctor_email) = LOWER(?) ORDER BY created_at DESC",
            (current_user["email"],),
        ).fetchall()

    return jsonify(
        {
            "records": [serialize_record(row) for row in rows],
            "role": current_user["role"],
            "storage_mode": "aws_s3" if is_s3_configured() else "local_encrypted_vault",
        }
    )


@app.route("/api/records/<int:record_id>/diagnosis", methods=["PUT"])
@require_auth
@require_role("doctor")
def update_diagnosis(record_id: int):
    current_user = g.current_user
    data = request.get_json(silent=True) or {}
    diagnosis = (data.get("diagnosis") or "").strip()

    if not diagnosis:
        return jsonify({"error": "Diagnosis / prescription notes cannot be empty."}), 400

    db = get_db()
    record = db.execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
    if record is None:
        return jsonify({"error": "Medical record not found."}), 404

    if record["doctor_email"].lower() != current_user["email"].lower():
        return (
            jsonify(
                {"error": "Access denied. This record is not assigned to your email."}
            ),
            403,
        )

    db.execute(
        "UPDATE records SET diagnosis = ? WHERE id = ?",
        (diagnosis, record_id),
    )
    db.commit()
    log_access(db, record, current_user, "ADD_DIAGNOSIS")

    updated = db.execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
    return jsonify(
        {
            "message": "Diagnosis and prescription notes saved.",
            "record": serialize_record(updated),
        }
    )


@app.route("/api/records/<int:record_id>/view", methods=["GET"])
@require_auth
def view_record(record_id: int):
    current_user = g.current_user
    db = get_db()
    record = db.execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
    if record is None:
        return jsonify({"error": "Medical record not found."}), 404

    is_authorized_patient = (
        current_user["role"] == "patient"
        and record["patient_id"] == current_user["id"]
    )
    is_authorized_doctor = (
        current_user["role"] == "doctor"
        and record["doctor_email"].lower() == current_user["email"].lower()
    )
    if not (is_authorized_patient or is_authorized_doctor):
        return jsonify({"error": "Access denied to this medical record."}), 403

    serialized = serialize_record(record)
    filename = serialized["filename"]
    ext = Path(filename).suffix.lstrip(".").lower()
    mimetype = ALLOWED_MIME_TYPES.get(
        ext, mimetypes.guess_type(filename)[0] or "application/octet-stream"
    )
    as_attachment = request.args.get("download") == "1"
    action = "DOWNLOAD_REPORT" if as_attachment else "VIEW_REPORT"

    if record["encryption_type"] == "AWS-S3-AES256" and is_s3_configured():
        bucket = os.getenv("S3_BUCKET_NAME", "").strip()
        try:
            s3 = get_s3_client()
            params = {"Bucket": bucket, "Key": record["s3_key"]}
            if as_attachment:
                params["ResponseContentDisposition"] = f'attachment; filename="{filename}"'
            else:
                params["ResponseContentDisposition"] = f'inline; filename="{filename}"'
            presigned_url = s3.generate_presigned_url(
                "get_object", Params=params, ExpiresIn=300
            )
            log_access(db, record, current_user, action)
            return jsonify(
                {
                    "mode": "presigned_url",
                    "url": presigned_url,
                    "expires_in": 300,
                    "filename": filename,
                    "content_type": mimetype,
                    "encryption_type": record["encryption_type"],
                }
            )
        except (BotoCoreError, ClientError, Exception) as exc:
            logger.error("Failed to generate S3 presigned URL: %s", exc)
            return jsonify({"error": "Could not generate S3 presigned URL."}), 502

    # Local Encrypted Vault decryption & streaming
    try:
        vault_path = _resolve_vault_path(record["s3_key"])
    except ValueError:
        return jsonify({"error": "Invalid vault file path."}), 400

    if not vault_path.exists():
        return jsonify({"error": "Encrypted file missing from local vault."}), 404

    try:
        fernet = get_fernet()
        decrypted_bytes = fernet.decrypt(vault_path.read_bytes())
    except InvalidToken:
        logger.error("Fernet decryption failed for record %s", record_id)
        return jsonify({"error": "Failed to decrypt medical document."}), 500

    log_access(db, record, current_user, action)
    return send_file(
        io.BytesIO(decrypted_bytes),
        mimetype=mimetype,
        as_attachment=as_attachment,
        download_name=filename,
    )


@app.route("/api/records/<int:record_id>/summarize", methods=["POST"])
@require_auth
def summarize_record(record_id: int):
    """Generate (or return cached) patient-friendly AI summary for a medical record."""
    current_user = g.current_user
    db = get_db()
    record = db.execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
    if record is None:
        return jsonify({"error": "Medical record not found."}), 404

    is_authorized_patient = (
        current_user["role"] == "patient"
        and record["patient_id"] == current_user["id"]
    )
    is_authorized_doctor = (
        current_user["role"] == "doctor"
        and record["doctor_email"].lower() == current_user["email"].lower()
    )
    if not (is_authorized_patient or is_authorized_doctor):
        return jsonify({"error": "Access denied to this medical record."}), 403

    body = request.get_json(silent=True) or {}
    force_refresh = bool(body.get("force", False))
    existing_summary = (record["ai_summary"] or "").strip()

    if existing_summary and not force_refresh:
        gemini_configured = bool(
            os.getenv("GEMINI_API_KEY", "").strip()
            and not _is_placeholder(os.getenv("GEMINI_API_KEY", ""))
        )
        return jsonify(
            {
                "summary": existing_summary,
                "mode": "gemini" if gemini_configured and "Smart Local Fallback" not in existing_summary else "smart_fallback",
                "cached": True,
                "record": serialize_record(record),
            }
        )

    try:
        file_bytes, _filename, mimetype = fetch_record_bytes(record)
    except FileNotFoundError:
        return jsonify({"error": "Encrypted file missing from storage."}), 404
    except InvalidToken:
        return jsonify({"error": "Failed to decrypt medical document for summarization."}), 500
    except (BotoCoreError, ClientError, ValueError) as exc:
        logger.error("Failed to fetch record %s for summarization: %s", record_id, exc)
        return jsonify({"error": "Unable to retrieve medical document for summarization."}), 502

    extracted_text = extract_pdf_text(file_bytes) if mimetype == "application/pdf" else ""
    summary_text, mode = generate_ai_summary(record, file_bytes, mimetype, extracted_text)

    db.execute(
        "UPDATE records SET ai_summary = ? WHERE id = ?",
        (summary_text, record_id),
    )
    db.commit()
    log_access(db, record, current_user, "AI_SUMMARY")

    updated = db.execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
    return jsonify(
        {
            "summary": summary_text,
            "mode": mode,
            "cached": False,
            "record": serialize_record(updated),
        }
    )


@app.route("/api/audit-logs", methods=["GET"])
@require_auth
def get_audit_logs():
    """Return HIPAA-style access audit logs scoped by RBAC role."""
    current_user = g.current_user
    db = get_db()

    if current_user["role"] == "patient":
        rows = db.execute(
            """
            SELECT al.*
            FROM access_logs al
            INNER JOIN records r ON r.id = al.record_id
            WHERE r.patient_id = ?
            ORDER BY al.timestamp DESC, al.id DESC
            """,
            (current_user["id"],),
        ).fetchall()
    else:
        rows = db.execute(
            """
            SELECT *
            FROM access_logs
            WHERE LOWER(viewer_email) = LOWER(?)
            ORDER BY timestamp DESC, id DESC
            """,
            (current_user["email"],),
        ).fetchall()

    return jsonify(
        {
            "logs": [dict(row) for row in rows],
            "role": current_user["role"],
        }
    )


# ---------------------------------------------------------------------------
# Serve Frontend Directly from Flask
# ---------------------------------------------------------------------------
@app.route("/", methods=["GET"])
def serve_index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/<path:filename>", methods=["GET"])
def serve_frontend_asset(filename: str):
    if filename.startswith("api/"):
        return jsonify({"error": "API endpoint not found."}), 404
    asset_path = (FRONTEND_DIR / filename).resolve()
    if FRONTEND_DIR.resolve() not in asset_path.parents or not asset_path.is_file():
        return send_from_directory(FRONTEND_DIR, "index.html")
    return send_from_directory(FRONTEND_DIR, filename)


init_db()

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)
