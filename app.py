import hashlib
import hmac
import tempfile
import os
import click
import json
import re
import secrets
import csv
import io
import re
import time
from werkzeug.utils import secure_filename
from decimal import Decimal, InvalidOperation
from flask import send_file
from sqlalchemy.exc import IntegrityError
import time
import uuid
from datetime import datetime, timedelta
from dotenv import load_dotenv
from flask import Flask, flash, g, render_template, request, session, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import URL, text
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from content_policy import evaluate_product
from werkzeug.security import check_password_hash, generate_password_hash
from functools import wraps
from datetime import datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from product_api import (
    EbayApiError,
    EbayProductApiClient,
    FixtureProductApiClient,
)
from operational_logging import configure_operational_logging

load_dotenv()

app = Flask(__name__)

app.config["PRODUCT_API_PROVIDER"] = os.getenv(
    "PRODUCT_API_PROVIDER", "fixture"
).strip().lower()

app.config["EBAY_CLIENT_ID"] = os.getenv("EBAY_CLIENT_ID", "").strip()
app.config["EBAY_CLIENT_SECRET"] = os.getenv("EBAY_CLIENT_SECRET", "").strip()
app.config["EBAY_SANDBOX"] = os.getenv(
    "EBAY_SANDBOX", "true"
).strip().lower() == "true"

# 23319 - Protect stored passwords / sessions
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PASSWORD_RESET_MAX_AGE"] = int(
    os.getenv("PASSWORD_RESET_MAX_AGE", "1800")
)
app.config["PASSWORD_RESET_SHOW_LINK"] = os.getenv(
    "PASSWORD_RESET_SHOW_LINK", "false"
).strip().lower() == "true"

app.config["SQLALCHEMY_DATABASE_URI"] = URL.create(
    drivername="mysql+pymysql",
    username=os.environ["DB_USER"],
    password=os.environ["DB_PASSWORD"],
    host=os.environ["DB_HOST"],
    port=int(os.getenv("DB_PORT", "3306")),
    database=os.environ["DB_NAME"],
)

# 23362 - Connect AWS-hosted database (keep connections alive)
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"pool_pre_ping": True, "pool_recycle": 280}

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)
operations_logger = configure_operational_logging()


@app.before_request
def begin_operational_request_log():
    """Attach a generated request identifier and start a duration timer."""

    g.request_id = uuid.uuid4().hex
    g.request_started_at = time.perf_counter()


@app.after_request
def finish_operational_request_log(response):
    """Log request metadata without form values, query values, or cookies."""

    duration_ms = round(
        (time.perf_counter() - getattr(g, "request_started_at", time.perf_counter()))
        * 1000,
        2,
    )
    request_id = getattr(g, "request_id", uuid.uuid4().hex)
    response.headers["X-Request-ID"] = request_id
    operations_logger.info(
        "request_completed",
        extra={
            "request_id": request_id,
            "method": request.method,
            "path": request.path,
            "status_code": response.status_code,
            "duration_ms": duration_ms,
        },
    )
    return response


@app.get("/health/live")
def health_live():
    """Confirm that the web process can serve requests."""

    return {"status": "ok", "service": "wide-load"}


@app.get("/health/ready")
def health_ready():
    """Confirm that the web process can reach its configured database."""

    try:
        db.session.execute(text("SELECT 1")).scalar_one()
    except Exception:
        db.session.rollback()
        operations_logger.exception("database_readiness_check_failed")
        return {"status": "unavailable", "database": "unavailable"}, 503

    return {"status": "ok", "database": "connected"}


@app.context_processor
def csrf_context():
    def csrf_token():
        if "_csrf_token" not in session:
            session["_csrf_token"] = secrets.token_hex(32)
        return session["_csrf_token"]

    return {"csrf_token": csrf_token}


def valid_csrf_token():
    expected = session.get("_csrf_token")
    submitted = request.form.get("csrf_token", "")

    return bool(expected) and secrets.compare_digest(
        expected, submitted
    )


SENSITIVE_AUDIT_KEY_PARTS = (
    "address",
    "api_key",
    "authorization",
    "cookie",
    "csrf",
    "email",
    "password",
    "phone",
    "secret",
    "token",
)
AUDIT_EMAIL_PATTERN = re.compile(
    r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
    re.IGNORECASE,
)
AUDIT_BEARER_PATTERN = re.compile(
    r"\bBearer\s+[A-Za-z0-9._~+/=-]+",
    re.IGNORECASE,
)


def sanitize_audit_text(value, max_length=500):
    """Remove common credentials and personal identifiers from audit text."""

    if value is None:
        return None
    cleaned = AUDIT_BEARER_PATTERN.sub("Bearer [REDACTED]", str(value))
    cleaned = AUDIT_EMAIL_PATTERN.sub("[REDACTED EMAIL]", cleaned)
    cleaned = " ".join(cleaned.split())
    return cleaned[:max_length]


def sanitize_audit_detail(value, depth=0):
    """Return bounded JSON-safe audit detail without sensitive key values."""

    if depth > 5:
        return "[TRUNCATED]"

    if isinstance(value, dict):
        sanitized = {}
        for raw_key, child in list(value.items())[:50]:
            key = str(raw_key)[:100]
            lowered_key = key.lower()
            if any(part in lowered_key for part in SENSITIVE_AUDIT_KEY_PARTS):
                continue
            sanitized[key] = sanitize_audit_detail(child, depth + 1)
        return sanitized

    if isinstance(value, (list, tuple)):
        return [sanitize_audit_detail(child, depth + 1) for child in value[:50]]

    if value is None or isinstance(value, (bool, int, float)):
        return value

    return sanitize_audit_text(value, max_length=1000)


def write_audit_log(category, actor_user_id=None, target_user_id=None,
                    sponsor_org_id=None, success=True, reason=None,
                    detail=None, username_attempted=None):

    safe_detail = (
        sanitize_audit_detail(detail) if detail is not None else None
    )

    db.session.execute(
        text("""
            INSERT INTO audit_log
                (category, actor_user_id, target_user_id,
                 sponsor_org_id, username_attempted,
                 success, reason, detail)
            VALUES
                (:category, :actor_user_id, :target_user_id,
                 :sponsor_org_id, :username_attempted,
                 :success, :reason, :detail)
        """),
        {
            "category": category,
            "actor_user_id": actor_user_id,
            "target_user_id": target_user_id,
            "sponsor_org_id": sponsor_org_id,
            "username_attempted": username_attempted,
            "success": success,
            "reason": sanitize_audit_text(reason),
            "detail": json.dumps(safe_detail) if safe_detail is not None else None
        }
    )


def audit_login(user=None, email="", success=False, reason=None):

    try:
        write_audit_log(
            category="LOGIN_ATTEMPT",
            actor_user_id=user["user_id"] if user else None,
            sponsor_org_id=user["sponsor_org_id"] if user else None,
            username_attempted=email,
            success=success,
            reason=reason,
            detail={
                "action": "LOGIN",
                "role": user["role"] if user else None
            }
        )
        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.exception("Unable to record login audit")
        raise

ACCOUNT_UNAVAILABLE_MESSAGE = (
    "Your driver account is not currently available. "
    "Contact your sponsor administrator for help."
)
PASSWORD_MIN_LENGTH = 12
PASSWORD_RESET_SALT = "driver-password-reset-v1"
PASSWORD_RESET_REQUEST_MESSAGE = (
    "If an active driver account matches that email, a password-reset "
    "link has been prepared."
)
INVALID_RESET_LINK_MESSAGE = (
    "This password-reset link is invalid, expired, or has already been "
    "used. Request a new link to continue."
)

def get_audit_actor_id():
    return session.get("impersonator_admin_id") or session.get("user_id")


USER_IMPORT_FIELDS = [
    "first_name",
    "last_name",
    "email",
    "phone",
    "role",
    "status",
    "sponsor_org_id",
    "shipping_address"
]

ORG_IMPORT_FIELDS = [
    "name",
    "contact_email",
    "phone",
    "point_dollar_value",
    "status"
]

USER_REQUIRED_FIELDS = [
    "first_name",
    "last_name",
    "email",
    "role"
]

ORG_REQUIRED_FIELDS = [
    "name",
    "contact_email"
]
def valid_import_email(email):
    return (
        len(email) <= 255
        and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
        is not None
    )
    

def import_organization(row , preview=False):
    name = row.get("name", "").strip()
    contact_email = row.get("contact_email", "").strip().lower()
    phone = row.get("phone", "").strip()
    point_value = row.get("point_dollar_value", "").strip() or "0.0100"
    status = row.get("status", "").strip().upper() or "ACTIVE"

    if not name:
        raise ValueError("Organization name is required.")

    if len(name) > 120:
        raise ValueError("Organization name exceeds 120 characters.")

    if not valid_import_email(contact_email):
        raise ValueError("Invalid or missing contact email.")

    if len(phone) > 40:
        raise ValueError("Phone number exceeds 40 characters.")

    if status not in ("ACTIVE", "SUSPENDED"):
        raise ValueError("Invalid organization status.")

    try:
        point_value = Decimal(point_value)
    except InvalidOperation:
        raise ValueError("Invalid point dollar value.")

    if not point_value.is_finite():
        raise ValueError("Invalid point dollar value.")

    if point_value < 0 or point_value > Decimal("999999.9999"):
        raise ValueError("Point dollar value is out of range.")

    if point_value.as_tuple().exponent < -4:
        raise ValueError("Point dollar value exceeds four decimal places.")

    existing_org = db.session.execute(
        text("""
            SELECT sponsor_org_id
            FROM sponsor_org
            WHERE name = :name
        """),
        {"name": name}
    ).first()

    if existing_org:
        raise ValueError("Organization name already exists.")

    if preview:
        return
    result = db.session.execute(
        text("""
            INSERT INTO sponsor_org
                (name, contact_email, phone,
                 point_dollar_value, status)
            VALUES
                (:name, :contact_email, :phone,
                 :point_dollar_value, :status)
        """),
        {
            "name": name,
            "contact_email": contact_email,
            "phone": phone or None,
            "point_dollar_value": point_value,
            "status": status
        }
    )

    sponsor_org_id = result.lastrowid

    write_audit_log(
        category="ACCOUNT",
        actor_user_id=session["user_id"],
        sponsor_org_id=sponsor_org_id,
        success=True,
        reason="Sponsor organization created through bulk import",
        detail={
            "action": "BULK_CREATE_ORGANIZATION",
            "organization_name": name
        }
    )

@app.route("/admin/bulk-import/preview", methods=["POST"])
def admin_bulk_import_preview():

    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    if not valid_csrf_token():
        return "Invalid CSRF token.", 400

    import_type = request.form.get("import_type")
    csv_file = request.files.get("csv_file")

    if import_type == "users":
        fields = USER_IMPORT_FIELDS
        required_fields = USER_REQUIRED_FIELDS
        import_function = import_user
        unique_field = "email"

    elif import_type == "organizations":
        fields = ORG_IMPORT_FIELDS
        required_fields = ORG_REQUIRED_FIELDS
        import_function = import_organization
        unique_field = "name"

    else:
        return {"error": "Invalid import type."}, 400

    if not csv_file or not csv_file.filename:
        return {"error": "Please select a CSV file."}, 400

    if not csv_file.filename.lower().endswith(".csv"):
        return {"error": "Only CSV files are supported."}, 400

    try:
        content = csv_file.read(1024 * 1024 + 1)

        if len(content) > 1024 * 1024:
            raise ValueError("CSV exceeds the 1 MB limit.")

        reader = csv.DictReader(
            io.StringIO(content.decode("utf-8-sig")),
            strict=True
        )

        if not reader.fieldnames:
            raise ValueError("CSV file is empty.")

        reader.fieldnames = [
            field.strip().lower()
            for field in reader.fieldnames
        ]

        if len(reader.fieldnames) != len(set(reader.fieldnames)):
            raise ValueError("Duplicate column names.")

        missing_fields = [
            field for field in required_fields
            if field not in reader.fieldnames
        ]

        if missing_fields:
            raise ValueError(
                "Missing required columns: "
                + ", ".join(missing_fields)
            )

        allowed_fields = fields + [
            "csv_row", "failure_reason"
        ]

        unknown_fields = [
            field for field in reader.fieldnames
            if field not in allowed_fields
        ]

        if unknown_fields:
            raise ValueError(
                "Unknown columns: "
                + ", ".join(unknown_fields)
            )

        rows = []

        for row in reader:

            if None in row or any(
                value is None for value in row.values()
            ):
                raise ValueError(
                    f"Malformed CSV near line {reader.line_num}."
                )

            rows.append((reader.line_num, row))

            if len(rows) > 1000:
                raise ValueError(
                    "A maximum of 1000 records is allowed."
                )

        if not rows:
            raise ValueError("CSV contains no records.")

    except (UnicodeDecodeError, csv.Error):
        return {"error": "Unable to read CSV file."}, 400

    except ValueError as error:
        return {"error": str(error)}, 400

    valid_rows = []
    failed_rows = []
    seen = set()

    for row_number, row in rows:

        clean_row = {
            field: row.get(field, "").strip()
            for field in fields
        }

        unique_value = clean_row[unique_field].casefold()

        try:
            if unique_value in seen:
                raise ValueError(
                    f"Duplicate {unique_field} within CSV file."
                )

            import_function(clean_row, preview=True)

            seen.add(unique_value)

            valid_rows.append({
                "row": row_number,
                "data": clean_row
            })

        except ValueError as error:

            failed_rows.append({
                "row": row_number,
                "data": clean_row,
                "reason": str(error)
            })

        except Exception:

            db.session.rollback()

            app.logger.exception("Bulk import preview failed")

            return {
                "error": "Unable to validate records."
            }, 500

    db.session.rollback()

    return {
        "fields": fields,
        "total": len(rows),
        "valid": valid_rows,
        "failed": failed_rows
    }

def import_user(row , preview=False):
    first_name = row.get("first_name", "").strip()
    last_name = row.get("last_name", "").strip()
    email = row.get("email", "").strip().lower()
    phone = row.get("phone", "").strip()
    role = row.get("role", "").strip().upper()
    status = row.get("status", "").strip().upper() or "ACTIVE"
    org_value = row.get("sponsor_org_id", "").strip()
    shipping_address = row.get("shipping_address", "").strip()

    if not first_name:
        raise ValueError("First name is required.")

    if not last_name:
        raise ValueError("Last name is required.")

    if len(first_name) > 80 or len(last_name) > 80:
        raise ValueError("First or last name exceeds 80 characters.")

    if not valid_import_email(email):
        raise ValueError("Invalid or missing email address.")

    if len(phone) > 40:
        raise ValueError("Phone number exceeds 40 characters.")

    if len(shipping_address) > 400:
        raise ValueError("Shipping address exceeds 400 characters.")

    if role not in ("DRIVER", "SPONSOR"):
        raise ValueError("Role must be DRIVER or SPONSOR.")

    if status not in ("ACTIVE", "PENDING", "INACTIVE"):
        raise ValueError("Invalid account status.")

    sponsor_org_id = None

    if org_value:
        try:
            sponsor_org_id = int(org_value)
        except ValueError:
            raise ValueError("Invalid Sponsor Organization ID.")

        organization = db.session.execute(
            text("""
                SELECT sponsor_org_id
                FROM sponsor_org
                WHERE sponsor_org_id = :sponsor_org_id
                  AND status = 'ACTIVE'
            """),
            {"sponsor_org_id": sponsor_org_id}
        ).first()

        if organization is None:
            raise ValueError(
                "Sponsor Organization does not exist or is inactive."
            )

    if role == "SPONSOR" and sponsor_org_id is None:
        raise ValueError("Sponsor users require a Sponsor Organization.")

    existing_user = db.session.execute(
        text("""
            SELECT user_id
            FROM app_user
            WHERE email = :email
        """),
        {"email": email}
    ).first()

    if existing_user:
        raise ValueError("Email already exists.")

    if preview:
     return
    password_hash = generate_password_hash(
        secrets.token_urlsafe(32)
    )

    result = db.session.execute(
        text("""
            INSERT INTO app_user
                (role, email, password_hash,
                 first_name, last_name, phone,
                 status, sponsor_org_id)
            VALUES
                (:role, :email, :password_hash,
                 :first_name, :last_name, :phone,
                 :status, :sponsor_org_id)
        """),
        {
            "role": role,
            "email": email,
            "password_hash": password_hash,
            "first_name": first_name,
            "last_name": last_name,
            "phone": phone or None,
            "status": status,
            "sponsor_org_id": sponsor_org_id
        }
    )

    user_id = result.lastrowid

    if role == "DRIVER":

        db.session.execute(
            text("""
                INSERT INTO driver_profile
                    (user_id, sponsor_org_id,
                     point_balance, shipping_address)
                VALUES
                    (:user_id, :sponsor_org_id,
                     0, :shipping_address)
            """),
            {
                "user_id": user_id,
                "sponsor_org_id": sponsor_org_id,
                "shipping_address": shipping_address or None
            }
        )

        if sponsor_org_id is not None:
            db.session.execute(
                text("""
                    INSERT INTO driver_sponsor_membership
                        (driver_user_id, sponsor_org_id,
                         status, point_balance)
                    VALUES
                        (:user_id, :sponsor_org_id,
                         'ACTIVE', 0)
                """),
                {
                    "user_id": user_id,
                    "sponsor_org_id": sponsor_org_id
                }
            )

    write_audit_log(
        category="ACCOUNT",
        actor_user_id=session["user_id"],
        target_user_id=user_id,
        sponsor_org_id=sponsor_org_id,
        success=True,
        reason="User created through bulk import",
        detail={
            "action": "BULK_CREATE_USER",
            "role": role,
            "status": status
        }
    )
IMPORT_FAILURE_DIR = os.path.join(
    tempfile.gettempdir(), "widelow_failed_imports"
)

IMPORT_FILE_LIFETIME = 3600

def clean_failed_imports():
    os.makedirs(IMPORT_FAILURE_DIR, mode=0o700, exist_ok=True)

    for filename in os.listdir(IMPORT_FAILURE_DIR):
        path = os.path.join(IMPORT_FAILURE_DIR, filename)

        if os.path.isfile(path):
            if time.time() - os.path.getmtime(path) > IMPORT_FILE_LIFETIME:
                try:
                    os.remove(path)
                except FileNotFoundError:
                    pass
def save_failed_import(fields, failed_rows):
    clean_failed_imports()

    token = secrets.token_hex(32)

    filename = f"{session['user_id']}_{token}.csv"

    path = os.path.join(IMPORT_FAILURE_DIR, filename)

    with open(path, "x", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fields + ["csv_row", "failure_reason"]
        )

        writer.writeheader()

        for row in failed_rows:
            safe_row = {}

            for field, value in row.items():
                value = str(value)

                # Prevent spreadsheet formula injection.
                if value.lstrip().startswith(("=", "+", "-", "@")):
                    value = "'" + value

                safe_row[field] = value

            writer.writerow(safe_row)

    return token


def get_import_history():
    records = db.session.execute(
        text("""
            SELECT
                a.event_time,
                CONCAT(u.first_name, ' ', u.last_name) AS admin_name,
                a.detail
            FROM audit_log AS a
            LEFT JOIN app_user AS u
                ON u.user_id = a.actor_user_id
            WHERE a.category = 'ACCOUNT'
              AND JSON_UNQUOTE(
                    JSON_EXTRACT(a.detail, '$.action')
                  ) = 'BULK_IMPORT'
            ORDER BY a.event_time DESC, a.audit_id DESC
            LIMIT 100
        """)
    ).mappings().all()

    history = []

    for record in records:
        detail = record["detail"]

        if isinstance(detail, str):
            detail = json.loads(detail)

        history.append({
            "event_time": record["event_time"],
            "admin_name": record["admin_name"],
            "import_type": detail.get("import_type"),
            "filename": detail.get("filename"),
            "total": detail.get("total", 0),
            "imported": detail.get("imported", 0),
            "failed": detail.get("failed", 0),
            "errors": detail.get("errors", [])
        })

    return history


@app.route("/admin/bulk-import", methods=["GET", "POST"])
def admin_bulk_import():

    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    message = None
    results = None

    if request.method == "POST":

        if not valid_csrf_token():
            return "Invalid CSRF token.", 400

        import_type = request.form.get("import_type")
        csv_file = request.files.get("csv_file")

        if import_type == "users":
            fields = USER_IMPORT_FIELDS
            required_fields = USER_REQUIRED_FIELDS
            import_function = import_user

        elif import_type == "organizations":
            fields = ORG_IMPORT_FIELDS
            required_fields = ORG_REQUIRED_FIELDS
            import_function = import_organization

        else:
            return "Invalid import type.", 400

        if not csv_file or not csv_file.filename:
            message = "Please select a CSV file."

        elif not csv_file.filename.lower().endswith(".csv"):
            message = "Only CSV files are supported."

        else:
            filename = secure_filename(csv_file.filename)

            try:
                # Limit uploaded CSV files to 1 MB.
                content = csv_file.read(1024 * 1024 + 1)

                if len(content) > 1024 * 1024:
                    raise ValueError("CSV file exceeds the 1 MB limit.")

                content = content.decode("utf-8-sig")

                reader = csv.DictReader(
                    io.StringIO(content),
                    strict=True
                )

                if not reader.fieldnames:
                    raise ValueError("CSV file is empty.")

                reader.fieldnames = [
                    field.strip().lower()
                    for field in reader.fieldnames
                ]

                if len(reader.fieldnames) != len(set(reader.fieldnames)):
                    raise ValueError("CSV contains duplicate column names.")

                missing_fields = [
                    field for field in required_fields
                    if field not in reader.fieldnames
                ]

                if missing_fields:
                    raise ValueError(
                        "Missing required columns: "
                        + ", ".join(missing_fields)
                    )

                allowed_fields = fields + [
                    "csv_row", "failure_reason"
                ]

                unknown_fields = [
                    field for field in reader.fieldnames
                    if field not in allowed_fields
                ]

                if unknown_fields:
                    raise ValueError(
                        "Unknown columns: "
                        + ", ".join(unknown_fields)
                    )

                # Read the entire CSV before inserting anything.
                rows = []

                for row in reader:
                    if None in row or any(
                        value is None for value in row.values()
                    ):
                        raise ValueError(
                            f"Malformed CSV near line {reader.line_num}."
                        )

                    rows.append((reader.line_num, row))

                    if len(rows) > 1000:
                        raise ValueError(
                            "A maximum of 1000 records is allowed."
                        )

                if not rows:
                    raise ValueError("CSV contains no records.")

            except (UnicodeDecodeError, csv.Error):
                message = "Unable to read the CSV file."

            except ValueError as error:
                message = str(error)

            if message is not None:

                write_audit_log(
                    category="ACCOUNT",
                    actor_user_id=session["user_id"],
                    success=False,
                    reason="Bulk import file rejected",
                    detail={
                        "action": "BULK_IMPORT",
                        "import_type": import_type,
                        "filename": filename,
                        "total": 0,
                        "imported": 0,
                        "failed": 0,
                        "errors": [
                            {"row": None, "reason": message}
                        ]
                    }
                )

                db.session.commit()

            else:
                imported = 0
                errors = []
                failed_rows = []

                for row_number, row in rows:

                    clean_row = {
                        field: row.get(field, "").strip()
                        for field in fields
                    }

                    error_reason = None

                    try:
                        import_function(clean_row)

                        db.session.commit()

                        imported += 1

                    except ValueError as error:
                        db.session.rollback()
                        error_reason = str(error)

                    except IntegrityError:
                        db.session.rollback()

                        error_reason = (
                            "Duplicate record or database "
                            "constraint violation."
                        )

                    except Exception:
                        db.session.rollback()

                        app.logger.exception(
                            "Bulk import record failed"
                        )

                        error_reason = "Database insertion failed."

                    if error_reason is not None:

                        errors.append({
                            "row": row_number,
                            "reason": error_reason
                        })

                        failed_rows.append({
                            **clean_row,
                            "csv_row": row_number,
                            "failure_reason": error_reason
                        })

                failure_token = None

                if failed_rows:
                    try:
                        failure_token = save_failed_import(
                            fields,
                            failed_rows
                        )
                    except OSError:
                        app.logger.exception(
                            "Failed to create error CSV"
                        )
                        message = (
                            "Import completed, but the failed-record "
                            "download could not be generated."
                        )

                results = {
                    "total": len(rows),
                    "imported": imported,
                    "failed": len(errors),
                    "errors": errors,
                    "failure_token": failure_token
                }

                # Permanently document the import.
                write_audit_log(
                    category="ACCOUNT",
                    actor_user_id=session["user_id"],
                    success=len(errors) == 0,
                    reason="Bulk import completed",
                    detail={
                        "action": "BULK_IMPORT",
                        "import_type": import_type,
                        "filename": filename,
                        "total": len(rows),
                        "imported": imported,
                        "failed": len(errors),
                        "errors": errors
                    }
                )

                db.session.commit()

    return render_template(
        "admin_bulk_import.html",
        message=message,
        results=results,
        import_history=get_import_history()
    )

@app.route("/admin/bulk-import/template/<import_type>")
def admin_import_template(import_type):

    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    if import_type == "users":
        fields = USER_IMPORT_FIELDS

    elif import_type == "organizations":
        fields = ORG_IMPORT_FIELDS

    else:
        return "Invalid import type.", 400

    output = io.StringIO()

    writer = csv.writer(output)
    writer.writerow(fields)

    csv_data = io.BytesIO(
        output.getvalue().encode("utf-8")
    )

    return send_file(
        csv_data,
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"{import_type}_template.csv"
    )


@app.route("/admin/bulk-import/failed/<token>")
def admin_download_failed_import(token):

    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    if not re.fullmatch(r"[a-f0-9]{64}", token):
        return "Invalid download token.", 400

    clean_failed_imports()

    filename = f"{session['user_id']}_{token}.csv"

    path = os.path.join(
        IMPORT_FAILURE_DIR,
        filename
    )

    if not os.path.isfile(path):
        return "Failed-record file not found or expired.", 404

    response = send_file(
        path,
        mimetype="text/csv",
        as_attachment=True,
        download_name="failed_import_records.csv"
    )

    response.headers["Cache-Control"] = "no-store"

    return response


def create_driver_notification(
    driver_user_id,
    sponsor_org_id,
    notification_type,
    title,
    message,
    preference=None,
):
    """Insert a driver alert, honoring an optional profile preference."""

    preference_columns = {
        "point": "point_alerts_enabled",
        "order": "order_alerts_enabled",
    }

    if preference is None:
        db.session.execute(
            text(
                """
                INSERT INTO driver_notification
                    (driver_user_id, sponsor_org_id, notification_type,
                     title, message)
                VALUES
                    (:driver_user_id, :sponsor_org_id, :notification_type,
                     :title, :message)
                """
            ),
            {
                "driver_user_id": driver_user_id,
                "sponsor_org_id": sponsor_org_id,
                "notification_type": notification_type,
                "title": title,
                "message": message,
            },
        )
        return

    preference_column = preference_columns.get(preference)
    if preference_column is None:
        raise ValueError("Unknown driver notification preference")

    db.session.execute(
        text(
            f"""
            INSERT INTO driver_notification
                (driver_user_id, sponsor_org_id, notification_type,
                 title, message)
            SELECT :driver_user_id, :sponsor_org_id, :notification_type,
                   :title, :message
            FROM driver_profile
            WHERE user_id = :driver_user_id
              AND {preference_column} = TRUE
            """
        ),
        {
            "driver_user_id": driver_user_id,
            "sponsor_org_id": sponsor_org_id,
            "notification_type": notification_type,
            "title": title,
            "message": message,
        },
    )


def sync_selected_driver_membership(driver_user_id, sponsor_org_id):
    """Mirror a selected active membership into the legacy profile cache."""

    result = db.session.execute(
        text(
            """
            UPDATE driver_profile AS dp
            JOIN driver_sponsor_membership AS dsm
              ON dsm.driver_user_id = dp.user_id
             AND dsm.sponsor_org_id = :sponsor_org_id
             AND dsm.status = 'ACTIVE'
            SET dp.sponsor_org_id = dsm.sponsor_org_id,
                dp.point_balance = dsm.point_balance
            WHERE dp.user_id = :driver_user_id
            """
        ),
        {
            "driver_user_id": driver_user_id,
            "sponsor_org_id": sponsor_org_id,
        },
    )
    return result.rowcount == 1

def get_password_validation_errors(password):
    """Return each unmet password-complexity requirement."""

    errors = []

    if len(password) < PASSWORD_MIN_LENGTH:
        errors.append(f"at least {PASSWORD_MIN_LENGTH} characters")
    if not any(character.isupper() for character in password):
        errors.append("an uppercase letter")
    if not any(character.islower() for character in password):
        errors.append("a lowercase letter")
    if not any(character.isdigit() for character in password):
        errors.append("a number")
    if not any(
        not character.isalnum() and not character.isspace()
        for character in password
    ):
        errors.append("a special character")

    return errors


def format_password_validation_errors(errors):
    """Return clear feedback while keeping the policy in one place."""

    return "Password must include " + ", ".join(errors) + "."


def get_password_requirements():
    """Return the password rules for driver-facing forms."""

    return [
        f"At least {PASSWORD_MIN_LENGTH} characters",
        "At least one uppercase letter",
        "At least one lowercase letter",
        "At least one number",
        "At least one special character",
    ]


def get_password_reset_serializer():
    return URLSafeTimedSerializer(
        app.config["SECRET_KEY"],
        salt=PASSWORD_RESET_SALT,
    )


def get_password_hash_fingerprint(password_hash):
    """Bind a reset token to the current password without exposing it."""

    return hashlib.sha256(password_hash.encode("utf-8")).hexdigest()


def create_password_reset_token(user_id, password_hash):
    return get_password_reset_serializer().dumps(
        {
            "user_id": user_id,
            "password_fingerprint": get_password_hash_fingerprint(
                password_hash
            ),
        }
    )


def get_password_reset_payload(token):
    """Return a verified reset payload, or None for invalid/expired data."""

    try:
        payload = get_password_reset_serializer().loads(
            token,
            max_age=app.config["PASSWORD_RESET_MAX_AGE"],
        )
    except (BadSignature, SignatureExpired):
        return None

    if not isinstance(payload, dict):
        return None
    if not isinstance(payload.get("user_id"), int):
        return None
    if not isinstance(payload.get("password_fingerprint"), str):
        return None

    return payload


def deliver_password_reset_link(user, reset_url):
    """Deliver through an injected sender; local testing may show the URL."""

    sender = app.extensions.get("password_reset_sender")
    if sender is not None:
        sender(
            email=user["email"],
            first_name=user["first_name"],
            reset_url=reset_url,
        )
        return

    app.logger.warning(
        "Password reset requested for driver user_id=%s, but no "
        "password_reset_sender is configured.",
        user["user_id"],
    )


@app.get("/")
def home():
    try:
        info = db.session.execute(
            text(
                """
                SELECT
                    team_number,
                    version_number,
                    release_date,
                    product_name,
                    product_description
                FROM about_info
                ORDER BY about_id DESC
                LIMIT 1
                """
            )
        ).mappings().first()

    except Exception:
        app.logger.exception("About information database error")
        db.session.rollback()
        info = None

    return render_template("index.html", info=info)

@app.get("/db-check")
def database_check():
    try:
        database_name = db.session.execute(
            text("SELECT DATABASE()")
        ).scalar_one()

        table_count = db.session.execute(
            text(
                """
                SELECT COUNT(*)
                FROM information_schema.tables
                WHERE table_schema = :schema_name
                """
            ),
            {"schema_name": database_name},
        ).scalar_one()

        return {
            "connected": True,
            "database": database_name,
            "table_count": table_count,
        }

    except Exception:
        app.logger.exception("Database connection failed")

        return {
            "connected": False,
            "message": "Database connection failed",
        }, 500


# 25133 - Sponsor Account Security and Access Protection

def sponsor_required(function):
    @wraps(function)
    def protected_function(*args, **kwargs):

        # User must be logged in
        if session.get("user_id") is None:
            return redirect(url_for("login"))

        # User must have the SPONSOR role
        if session.get("role") != "SPONSOR":
            return "Access denied.", 403

        return function(*args, **kwargs)

    return protected_function


def driver_required(function):
    """Allow only authenticated driver accounts to access a route."""

    @wraps(function)
    def protected_function(*args, **kwargs):
        if session.get("user_id") is None:
            return redirect(url_for("driver_login"))

        if session.get("role") != "DRIVER":
            return "Access denied.", 403

        try:
            active_driver = db.session.execute(
                text(
                    """
                    SELECT 1
                    FROM app_user AS u
                    JOIN driver_profile AS d
                      ON d.user_id = u.user_id
                    JOIN sponsor_org AS s
                      ON s.sponsor_org_id = d.sponsor_org_id
                    WHERE u.user_id = :user_id
                      AND u.role = 'DRIVER'
                      AND u.status = 'ACTIVE'
                      AND s.status = 'ACTIVE'
                    """
                ),
                {"user_id": session["user_id"]},
            ).first()
        except Exception:
            db.session.rollback()
            app.logger.exception("Driver account verification failed")
            return "Unable to verify driver account right now.", 500

        if active_driver is None:
            session.clear()
            return ACCOUNT_UNAVAILABLE_MESSAGE, 403

        return function(*args, **kwargs)

    return protected_function

# 22356 & 22355 - Log in with credentials and automatically determine user type
ROLE_HOME_PAGES = {
    "DRIVER": "driver_dashboard",
    "SPONSOR": "sponsor_dashboard",
    # The admin dashboard has not been implemented yet. Keep authenticated
    # admins on the existing home page until that route is available.
    "ADMIN": "admin_home",
}

@app.route("/login", methods=["GET", "POST"])
def login():
     # If an admin is already logged in, send them back to the admin page
    if session.get("user_id") and session.get("role") == "ADMIN":
        return redirect(url_for("admin_home"))
    message = None
    if request.args.get("password_reset") == "success":
        message = "Your password was reset successfully. You can now sign in."
    email = ""

    if request.method == "POST":
        session.clear()

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            audit_login(
                email=email,
                 success=False,
                 reason="Missing login credentials"
        )
        message = "Please enter both an email and password."

        try:
            user = db.session.execute(
                text(
                    """
                    SELECT u.user_id, u.role, u.password_hash, u.status,
                           CASE
                               WHEN u.role = 'DRIVER'
                                   THEN d.sponsor_org_id
                               ELSE u.sponsor_org_id
                           END AS sponsor_org_id
                    FROM app_user AS u
                    LEFT JOIN driver_profile AS d
                      ON d.user_id = u.user_id
                    WHERE u.email = :email
                    """
                ),
                {"email": email},
            ).mappings().first()
        except Exception:
            app.logger.exception("Login database error")
            db.session.rollback()
            message = "Unable to sign in right now. Please try again."
            return render_template(
                "driver_login.html",
                message=message,
                email=email,
            )

        home_page = ROLE_HOME_PAGES.get(user["role"]) if user else None
        credentials_are_valid = (
            user is not None
            and home_page is not None
            and user["password_hash"] is not None
            and check_password_hash(user["password_hash"], password)
        )
        
        if not credentials_are_valid or user["status"] != "ACTIVE":
            audit_login(
                user=user,
                email=email,
                success=False,
                reason="Invalid credentials or account unavailable"
            )
        else:
            audit_login(
                user=user,
                email=email,
                success=True,
                reason="Successful login"
            )


        if credentials_are_valid and user["status"] != "ACTIVE":


            if user["status"] == "INACTIVE":
                message = ACCOUNT_UNAVAILABLE_MESSAGE
                return render_template(
                    "driver_login.html",
                    message=message,
                    email=email,
                )
            if user["role"] == "DRIVER":
                # Check whether this driver has submitted an application.
                application = db.session.execute(
                    text(
                        """
                        SELECT status
                        FROM driver_application
                        WHERE driver_user_id = :user_id
                        ORDER BY created_at DESC
                        LIMIT 1
                        """
                    ),
                    {
                        "user_id": user["user_id"]
                    },
                ).mappings().first()

                if application is not None and application["status"] in ("INCOMPLETE", "PENDING", "REJECTED"):
                    session["user_id"] = user["user_id"]
                    session["role"] = user["role"]

                    if user["sponsor_org_id"] is not None:
                        session["sponsor_org_id"] = user["sponsor_org_id"]

                    if application["status"] == "INCOMPLETE":
                        return redirect(url_for("driver_apply"))

                    return redirect(url_for("application_status"))

                message = ACCOUNT_UNAVAILABLE_MESSAGE

            else:
                message = "Invalid email or password."

        elif credentials_are_valid:
            session["user_id"] = user["user_id"]
            session["role"] = user["role"]

            if user["sponsor_org_id"] is not None:
                session["sponsor_org_id"] = user["sponsor_org_id"]

            return redirect(url_for(home_page))

        # Use one response for unknown, inactive, and incorrect-password
        # accounts so the form does not reveal whether an email is registered.
        if not credentials_are_valid:
            message = "Invalid email or password."

    return render_template(
        "driver_login.html",
        message=message,
        email=email,
    )


# 22359, 22360 & 22361 - Driver password-reset workflow

@app.route("/driver/password/forgot", methods=["GET", "POST"])
def driver_forgot_password():
    message = None
    email = ""
    reset_link = None

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not email:
            message = "Please enter your email address."
        else:
            try:
                user = db.session.execute(
                    text(
                        """
                        SELECT u.user_id, u.email, u.first_name,
                               u.password_hash
                        FROM app_user AS u
                        JOIN driver_profile AS d
                          ON d.user_id = u.user_id
                        WHERE u.email = :email
                          AND u.role = 'DRIVER'
                          AND u.status = 'ACTIVE'
                        """
                    ),
                    {"email": email},
                ).mappings().first()
            except Exception:
                db.session.rollback()
                app.logger.exception("Password-reset request database error")
                return render_template(
                    "driver_forgot_password.html",
                    message=(
                        "Unable to process the request right now. "
                        "Please try again."
                    ),
                    email=email,
                    reset_link=None,
                ), 500

            if user is not None and user["password_hash"]:
                token = create_password_reset_token(
                    user["user_id"],
                    user["password_hash"],
                )
                generated_link = url_for(
                    "driver_reset_password",
                    token=token,
                    _external=True,
                )
                try:
                    deliver_password_reset_link(user, generated_link)
                except Exception:
                    app.logger.exception("Password-reset delivery failed")

                is_designated_test_account = user["email"].lower().endswith(
                    "@example.test"
                )
                if (
                    app.config["PASSWORD_RESET_SHOW_LINK"]
                    or app.config.get("TESTING")
                    or is_designated_test_account
                ):
                    reset_link = generated_link

            # Always use the same public response so account membership is
            # not disclosed to someone submitting arbitrary email addresses.
            message = PASSWORD_RESET_REQUEST_MESSAGE

    return render_template(
        "driver_forgot_password.html",
        message=message,
        email=email,
        reset_link=reset_link,
    )


@app.route("/driver/password/reset/<token>", methods=["GET", "POST"])
def driver_reset_password(token):
    payload = get_password_reset_payload(token)
    if payload is None:
        return render_template(
            "driver_reset_password.html",
            valid_link=False,
            message=INVALID_RESET_LINK_MESSAGE,
            password_requirements=get_password_requirements(),
        )

    try:
        user = db.session.execute(
            text(
                """
                SELECT u.user_id, u.password_hash
                FROM app_user AS u
                JOIN driver_profile AS d
                  ON d.user_id = u.user_id
                WHERE u.user_id = :user_id
                  AND u.role = 'DRIVER'
                  AND u.status = 'ACTIVE'
                """
            ),
            {"user_id": payload["user_id"]},
        ).mappings().first()
    except Exception:
        db.session.rollback()
        app.logger.exception("Password-reset validation database error")
        return "Unable to validate this reset link right now.", 500

    token_matches_current_password = (
        user is not None
        and user["password_hash"]
        and hmac.compare_digest(
            payload["password_fingerprint"],
            get_password_hash_fingerprint(user["password_hash"]),
        )
    )
    if not token_matches_current_password:
        return render_template(
            "driver_reset_password.html",
            valid_link=False,
            message=INVALID_RESET_LINK_MESSAGE,
            password_requirements=get_password_requirements(),
        )

    message = None
    password_errors = []
    if request.method == "POST":
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not new_password or not confirm_password:
            message = "Please enter and confirm your new password."
        elif new_password != confirm_password:
            message = "New passwords do not match."
        else:
            password_errors = get_password_validation_errors(new_password)
            if password_errors:
                message = format_password_validation_errors(password_errors)
            elif check_password_hash(user["password_hash"], new_password):
                message = "Choose a password different from your current password."
            else:
                new_password_hash = generate_password_hash(new_password)
                try:
                    update_result = db.session.execute(
                        text(
                            """
                            UPDATE app_user
                            SET password_hash = :new_password_hash
                            WHERE user_id = :user_id
                              AND role = 'DRIVER'
                              AND password_hash = :current_password_hash
                            """
                        ),
                        {
                            "new_password_hash": new_password_hash,
                            "user_id": user["user_id"],
                            "current_password_hash": user["password_hash"],
                        },
                    )
                    if update_result.rowcount != 1:
                        db.session.rollback()
                        return render_template(
                            "driver_reset_password.html",
                            valid_link=False,
                            message=INVALID_RESET_LINK_MESSAGE,
                            password_requirements=get_password_requirements(),
                        )

                    db.session.execute(
                        text(
                            """
                            INSERT INTO audit_log
                                (category, actor_user_id, target_user_id,
                                 success, reason)
                            VALUES
                                ('PASSWORD_CHANGE', :user_id, :user_id,
                                 TRUE, :reason)
                            """
                        ),
                        {
                            "user_id": user["user_id"],
                            "reason": "Driver completed password reset",
                        },
                    )
                    db.session.commit()
                except Exception:
                    db.session.rollback()
                    app.logger.exception("Driver password reset failed")
                    message = (
                        "Unable to reset your password right now. "
                        "Please try again."
                    )
                else:
                    session.clear()
                    return redirect(url_for("login", password_reset="success"))

    return render_template(
        "driver_reset_password.html",
        valid_link=True,
        message=message,
        password_errors=password_errors,
        password_requirements=get_password_requirements(),
    )

@app.route("/logout", methods=["GET", "POST"])
def logout():
    if session.get("impersonator_admin_id") is not None:
        return redirect(url_for("impersonation_logout_notice"))

    session.clear()
    return redirect(url_for("login"))

@app.route("/impersonation/logout-notice")
def impersonation_logout_notice():
    if session.get("impersonator_admin_id") is None:
        return redirect(url_for("login"))

    return render_template("impersonation_logout_notice.html")


# 25132 & 25134 - Implement Sponsor Login Functionality ...

# 25132 & 25134 - Implement Sponsor Login Functionality & Update and Improve Sponsor Login Functionality


@app.get("/sponsor/dashboard")
@sponsor_required
def sponsor_dashboard():
    return render_template("sponsor_dashboard.html")

def get_product_search_client():
    cached_client = app.extensions.get("product_search_client")
    if cached_client is not None:
        return cached_client

    provider = app.config["PRODUCT_API_PROVIDER"]

    if provider == "fixture":
        client = FixtureProductApiClient()
    elif provider == "ebay":
        client = EbayProductApiClient(
            app.config["EBAY_CLIENT_ID"],
            app.config["EBAY_CLIENT_SECRET"],
            sandbox=app.config["EBAY_SANDBOX"],
        )
    else:
        raise ValueError("Unsupported product API provider")

    app.extensions["product_search_client"] = client
    return client


@app.get("/sponsor/products/search")
@sponsor_required
def sponsor_product_search():
    try:
        sponsor = db.session.execute(
            text(
                """
                SELECT u.user_id
                FROM app_user AS u
                JOIN sponsor_org AS so
                    ON so.sponsor_org_id = u.sponsor_org_id
                WHERE u.user_id = :user_id
                  AND u.role = 'SPONSOR'
                  AND u.status = 'ACTIVE'
                  AND so.status = 'ACTIVE'
                """
            ),
            {"user_id": session["user_id"]},
        ).first()
    except Exception:
        db.session.rollback()
        app.logger.error("Sponsor search authorization lookup failed")
        return "Unable to verify sponsor access right now.", 503

    if sponsor is None:
        return "Access denied.", 403

    query = request.args.get("q", "").strip()
    products = []
    error = None
    searched = False
    status = 200
    hidden_count = 0

    provider = app.config["PRODUCT_API_PROVIDER"]
    source_label = (
        "Fixture development data"
        if provider == "fixture"
        else (
            "eBay Sandbox"
            if app.config["EBAY_SANDBOX"]
            else "eBay Production"
        )
    )

    if len(query) > 100:
        error = "Please use a search query of 100 characters or fewer."
        status = 400
    elif query:
        try:
            found_products = get_product_search_client().search(query)
            products = [
                product
                for product in found_products
                if evaluate_product(product).allowed
            ]
            hidden_count = len(found_products) - len(products)
            searched = True
        except (EbayApiError, ValueError):
            app.logger.error(
                "Product search failed for provider %s", provider
            )
            error = "Product search is unavailable. Please try again later."
            status = 503

    return render_template(
        "sponsor_product_search.html",
        query=query,
        products=products,
        error=error,
        searched=searched,
        source_label=source_label,
        hidden_count=hidden_count
    ), status
def get_active_sponsor_org_id(user_id):
    """Return the sponsor org for an active sponsor user, else None."""

    row = db.session.execute(
        text(
            """
            SELECT u.sponsor_org_id
            FROM app_user AS u
            JOIN sponsor_org AS so
                ON so.sponsor_org_id = u.sponsor_org_id
            WHERE u.user_id = :user_id
              AND u.role = 'SPONSOR'
              AND u.status = 'ACTIVE'
              AND so.status = 'ACTIVE'
            """
        ),
        {"user_id": user_id},
    ).first()

    return None if row is None else row[0]


def build_catalog_item_values(product) -> dict:
    """Validate a provider product and return column values for storage."""

    if product.availability != "AVAILABLE":
        raise ValueError(
            "This product is currently unavailable and cannot be added."
        )

    try:
        price = Decimal(str(product.price_usd)).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
    except (InvalidOperation, ValueError):
        raise ValueError("This product has an invalid price.")

    if price <= 0 or price > Decimal("99999999.99"):
        raise ValueError("This product has an unsupported price.")

    title = (product.title or "").strip()[:300]
    if not title:
        raise ValueError("This product has no title.")

    description = (product.description or "").strip()[:5000] or None

    image_url = product.image_url
    if not (
        isinstance(image_url, str)
        and image_url.startswith("https://")
        and len(image_url) <= 1000
    ):
        image_url = None

    return {
        "title": title,
        "description": description,
        "price_usd": str(price),
        "image_url": image_url,
    }


@app.post("/sponsor/products/add")
@sponsor_required
def sponsor_add_catalog_product():
    """Copy one provider product into the sponsor's own catalog."""

    external_product_id = request.form.get("external_product_id", "").strip()
    query = request.form.get("q", "").strip()[:100]
    back = (
        url_for("sponsor_product_search", q=query)
        if query
        else url_for("sponsor_product_search")
    )

    if not external_product_id or len(external_product_id) > 120:
        flash("That product could not be added.", "error")
        return redirect(back)

    try:
        sponsor_org_id = get_active_sponsor_org_id(session["user_id"])
    except Exception:
        db.session.rollback()
        app.logger.exception("Sponsor catalog authorization failed")
        return "Unable to verify sponsor access right now.", 503

    if sponsor_org_id is None:
        return "Access denied.", 403

    try:
        product = get_product_search_client().get_by_external_id(
            external_product_id
        )
    except (EbayApiError, ValueError):
        app.logger.error("Product lookup failed during catalog add")
        flash("Product lookup is unavailable. Please try again later.", "error")
        return redirect(back)

    if product is None:
        flash("That product could not be found.", "error")
        return redirect(back)

    verdict = evaluate_product(product)
    if not verdict.allowed:
        app.logger.info(
            "Blocked catalog add of %s: %s",
            product.external_product_id,
            verdict.reason,
        )
        flash(
            "That product can't be added because it doesn't meet the "
            "catalog content guidelines.",
            "error",
        )
        return redirect(back)

    try:
        values = build_catalog_item_values(product)
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(back)

    parameters = {
        **values,
        "sponsor_org_id": sponsor_org_id,
        "external_product_id": product.external_product_id,
    }

    try:
        existing = db.session.execute(
            text(
                """
                SELECT catalog_item_id, active
                FROM catalog_item
                WHERE sponsor_org_id = :sponsor_org_id
                  AND external_product_id = :external_product_id
                """
            ),
            parameters,
        ).mappings().first()

        if existing is not None and existing["active"]:
            db.session.rollback()
            flash("That product is already in your catalog.", "error")
            return redirect(back)

        if existing is None:
            db.session.execute(
                text(
                    """
                    INSERT INTO catalog_item (
                        sponsor_org_id, external_product_id, title,
                        description, price_usd, image_url,
                        active, last_synced_at
                    )
                    VALUES (
                        :sponsor_org_id, :external_product_id, :title,
                        :description, :price_usd, :image_url,
                        1, CURRENT_TIMESTAMP
                    )
                    """
                ),
                parameters,
            )
        else:
            db.session.execute(
                text(
                    """
                    UPDATE catalog_item
                    SET title = :title,
                        description = :description,
                        price_usd = :price_usd,
                        image_url = :image_url,
                        active = 1,
                        last_synced_at = CURRENT_TIMESTAMP
                    WHERE catalog_item_id = :catalog_item_id
                      AND sponsor_org_id = :sponsor_org_id
                    """
                ),
                {
                    **parameters,
                    "catalog_item_id": existing["catalog_item_id"],
                },
            )

        db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception("Sponsor catalog add failed")
        flash("Unable to add that product right now.", "error")
        return redirect(back)

    flash(f"{values['title']} was added to your catalog.", "success")
    return redirect(back)


@app.get("/sponsor/catalog")
@sponsor_required
def sponsor_catalog():
    """List the sponsor's active catalog items with remove actions."""

    try:
        sponsor_org_id = get_active_sponsor_org_id(session["user_id"])
        if sponsor_org_id is None:
            return "Access denied.", 403

        items = db.session.execute(
            text(
                """
                SELECT catalog_item_id, external_product_id, title,
                       category, price_usd
                FROM catalog_item
                WHERE sponsor_org_id = :sponsor_org_id
                  AND active = 1
                ORDER BY title ASC, catalog_item_id ASC
                LIMIT 200
                """
            ),
            {"sponsor_org_id": sponsor_org_id},
        ).mappings().all()
    except Exception:
        db.session.rollback()
        app.logger.exception("Sponsor catalog list failed")
        return "Unable to load your catalog right now.", 500

    return render_template("sponsor_catalog.html", items=items)


@app.post("/sponsor/catalog/<int:catalog_item_id>/remove")
@sponsor_required
def sponsor_remove_catalog_item(catalog_item_id):
    """Deactivate one of the sponsor's own catalog items."""

    try:
        sponsor_org_id = get_active_sponsor_org_id(session["user_id"])
        if sponsor_org_id is None:
            return "Access denied.", 403

        result = db.session.execute(
            text(
                """
                UPDATE catalog_item
                SET active = 0
                WHERE catalog_item_id = :catalog_item_id
                  AND sponsor_org_id = :sponsor_org_id
                  AND active = 1
                """
            ),
            {
                "catalog_item_id": catalog_item_id,
                "sponsor_org_id": sponsor_org_id,
            },
        )

        if result.rowcount != 1:
            db.session.rollback()
            return "Catalog item not found.", 404

        db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception("Sponsor catalog removal failed")
        return "Unable to remove that product right now.", 500

    flash("The product was removed from your catalog.", "success")
    return redirect(url_for("sponsor_catalog"))

# - admin can login
@app.get("/admin/home")
def admin_home():
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    return render_template("admin_home.html")

@app.route("/admin/profile", methods=["GET", "POST"])
def admin_profile():
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    user_id = session["user_id"]
    message = None

    # Only allow the phone number to be updated
    if request.method == "POST":
        phone = request.form.get("phone", "").strip()

        db.session.execute(
            text(
                """
                UPDATE app_user
                SET phone = :phone
                WHERE user_id = :user_id
                  AND role = 'ADMIN'
                """
            ),
            {
                "phone": phone or None,
                "user_id": user_id
            }
        )

        db.session.commit()
        message = "Phone number updated successfully."

    # Get the admin's profile information
    user = db.session.execute(
        text(
            """
            SELECT
                user_id,
                first_name,
                last_name,
                email,
                phone
            FROM app_user
            WHERE user_id = :user_id
              AND role = 'ADMIN'
            """
        ),
        {"user_id": user_id}
    ).mappings().first()

    if user is None:
        return "Admin profile not found.", 404

    return render_template(
        "admin_profile.html",
        user=user,
        message=message
    )

@app.route("/admin/update", methods=["GET", "POST"])
def admin_update():
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    user_id = session["user_id"]
    message = None

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        # Get the current password hash for this admin
        user = db.session.execute(
            text(
                """
                SELECT password_hash
                FROM app_user
                WHERE user_id = :user_id
                  AND role = 'ADMIN'
                """
            ),
            {"user_id": user_id}
        ).mappings().first()

        if user is None:
            return "Admin account not found.", 404

        # Check the current password
        if not check_password_hash(
            user["password_hash"],
            current_password
        ):
            message = "Current password is incorrect."

        # Make sure the new password is long enough
        elif len(new_password) < 8:
            message = "New password must be at least 8 characters."

        # Make sure both new passwords match
        elif new_password != confirm_password:
            message = "New passwords do not match."

        else:
            # Hash the new password
            new_password_hash = generate_password_hash(new_password)

            # Store the new hash in the database
            db.session.execute(
                text(
                    """
                    UPDATE app_user
                    SET password_hash = :password_hash
                    WHERE user_id = :user_id
                      AND role = 'ADMIN'
                    """
                ),
                {
                    "password_hash": new_password_hash,
                    "user_id": user_id
                }
            )

            db.session.commit()

            message = "Password updated successfully."

    return render_template(
        "admin_update.html",
        message=message
    )
    
@app.route("/admin/users")
def admin_user_index():
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    users = db.session.execute(
        text(
            """
            SELECT
                u.user_id,
                u.role,
                u.first_name,
                u.last_name,
                u.created_at,
                u.email,
                so.sponsor_org_id,
                so.name AS organization_name

            FROM app_user AS u

            LEFT JOIN driver_profile AS dp
                ON u.user_id = dp.user_id
                AND u.role = 'DRIVER'

            LEFT JOIN sponsor_org AS so
                ON so.sponsor_org_id =
                    CASE
                        WHEN u.role = 'DRIVER'
                            THEN dp.sponsor_org_id
                        WHEN u.role = 'SPONSOR'
                            THEN u.sponsor_org_id
                        ELSE NULL
                    END

            ORDER BY
                u.last_name ASC,
                u.first_name ASC,
                u.email ASC
            """
        )
    ).mappings().all()

    # Retrieve all sponsor organizations
    organizations = db.session.execute(
        text(
            """
            SELECT
                sponsor_org_id,
                name,
                contact_email,
                status,
                created_at
            FROM sponsor_org
            ORDER BY name ASC
            """
        )
    ).mappings().all()

    return render_template(
        "admin_user_index.html",
        users=users,
        organizations=organizations
    )


@app.route("/admin/users/<int:user_id>")
def admin_user_detail(user_id):
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    user = db.session.execute(
        text(
            """
            SELECT
                u.user_id,
                u.role,
                u.first_name,
                u.last_name,
                u.email,
                u.phone,
                u.status,
                u.created_at,

                dp.point_balance,
                dp.shipping_address,

                so.sponsor_org_id,
                so.name AS organization_name

            FROM app_user AS u

            LEFT JOIN driver_profile AS dp
                ON u.user_id = dp.user_id
                AND u.role = 'DRIVER'

            LEFT JOIN sponsor_org AS so
                ON so.sponsor_org_id =
                    CASE
                        WHEN u.role = 'DRIVER'
                            THEN dp.sponsor_org_id
                        WHEN u.role = 'SPONSOR'
                            THEN u.sponsor_org_id
                        ELSE NULL
                    END

            WHERE u.user_id = :user_id
            """
        ),
        {"user_id": user_id}
    ).mappings().first()

    if user is None:
        return "User not found.", 404

    application = None
    sponsor_organizations = []

    if user["role"] == "DRIVER":
        application = db.session.execute(
            text("""
                SELECT application_id, status, sponsor_org_id,
                       created_at, decided_at
                FROM driver_application
                WHERE driver_user_id = :user_id
                ORDER BY created_at DESC, application_id DESC
                LIMIT 1
            """),
            {"user_id": user_id}
        ).mappings().first()

        sponsor_organizations = db.session.execute(
            text("""
                SELECT sponsor_org_id, name
                FROM sponsor_org
                WHERE status = 'ACTIVE'
                ORDER BY name
            """)
        ).mappings().all()

    return render_template(
        "admin_user_detail.html",
        user=user,
        application=application,
        sponsor_organizations=sponsor_organizations
    )

@app.post("/admin/users/<int:user_id>/points")
def admin_adjust_driver_points(user_id):
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    if not valid_csrf_token():
        return "Invalid form token.", 400

    action = request.form.get("action", "")
    reason = request.form.get("reason", "").strip()

    try:
        points = int(request.form.get("points", ""))
    except ValueError:
        return "Invalid point amount.", 400

    if action not in ("add", "deduct") or points <= 0:
        return "Invalid point adjustment.", 400

    if not reason or len(reason) > 500:
        return "A reason of 500 characters or fewer is required.", 400

    try:
        driver = db.session.execute(
            text("""
                SELECT dsm.point_balance, dp.sponsor_org_id
                FROM driver_profile AS dp
                JOIN driver_sponsor_membership AS dsm
                  ON dsm.driver_user_id = dp.user_id
                 AND dsm.sponsor_org_id = dp.sponsor_org_id
                JOIN app_user AS u ON u.user_id = dp.user_id
                WHERE dp.user_id = :user_id
                  AND u.role = 'DRIVER'
                  AND dsm.status = 'ACTIVE'
                FOR UPDATE
            """),
            {"user_id": user_id}
        ).mappings().first()

        if driver is None:
            db.session.rollback()
            return "Driver not found.", 404

        old_balance = driver["point_balance"]
        change = points if action == "add" else -points
        new_balance = old_balance + change

        if new_balance < 0:
            db.session.rollback()
            flash("Cannot deduct more points than the driver has.", "error")
            return redirect(url_for("admin_user_detail", user_id=user_id))

        db.session.execute(
            text("""
                UPDATE driver_sponsor_membership
                SET point_balance = :new_balance
                WHERE driver_user_id = :user_id
                  AND sponsor_org_id = :sponsor_org_id
                  AND status = 'ACTIVE'
            """),
            {
                "new_balance": new_balance,
                "user_id": user_id,
                "sponsor_org_id": driver["sponsor_org_id"]
            }
        )

        db.session.execute(
            text("""
                UPDATE driver_profile
                SET point_balance = :new_balance
                WHERE user_id = :user_id
            """),
            {
                "new_balance": new_balance,
                "user_id": user_id
            }
        )

        change_label = f"+{change}" if change > 0 else str(change)
        create_driver_notification(
            driver_user_id=user_id,
            sponsor_org_id=driver["sponsor_org_id"],
            notification_type="POINT_CHANGE",
            title="Your points changed",
            message=(
                f"An administrator recorded a {change_label} point change "
                f"for {reason}. Your new balance is {new_balance} points."
            ),
            preference="point",
        )

        db.session.execute(
            text("""
                INSERT INTO point_change
                    (driver_user_id, sponsor_org_id,
                     actor_user_id, points, reason)
                VALUES
                    (:driver_user_id, :sponsor_org_id,
                     :actor_user_id, :points, :reason)
            """),
            {
                "driver_user_id": user_id,
                "sponsor_org_id": driver["sponsor_org_id"],
                "actor_user_id": session["user_id"],
                "points": change,
                "reason": reason
            }
        )

        write_audit_log(
            category="POINT_CHANGE",
            actor_user_id=session["user_id"],
            target_user_id=user_id,
            sponsor_org_id=driver["sponsor_org_id"],
            success=True,
            reason=reason,
            detail={
                "action": "ADMIN_POINT_ADJUSTMENT",
                "adjustment_type": action,
                "points_changed": change,
                "previous_balance": old_balance,
                "new_balance": new_balance
            }
        )

        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.exception("Admin point adjustment failed")
        return "Unable to adjust driver points.", 500

    flash("Driver points updated successfully.", "success")
    return redirect(url_for("admin_user_detail", user_id=user_id))


@app.post("/admin/users/<int:user_id>/status")
def admin_change_driver_status(user_id):
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    if not valid_csrf_token():
        return "Invalid form token.", 400

    new_status = request.form.get("status", "")

    if new_status not in ("PENDING", "ACTIVE", "INACTIVE"):
        return "Invalid account status.", 400

    try:
        driver = db.session.execute(
            text("""
                SELECT status
                FROM app_user
                WHERE user_id = :user_id
                  AND role = 'DRIVER'
                FOR UPDATE
            """),
            {"user_id": user_id}
        ).mappings().first()

        if driver is None:
            db.session.rollback()
            return "Driver not found.", 404

        old_status = driver["status"]

        if new_status == "ACTIVE":
            profile = db.session.execute(
                text("""
                    SELECT user_id
                    FROM driver_profile
                    WHERE user_id = :user_id
                """),
                {"user_id": user_id}
            ).first()

            if profile is None:
                db.session.rollback()
                flash("Create the Driver's profile before activating the account.", "error")
                return redirect(url_for("admin_user_detail", user_id=user_id))

        db.session.execute(
            text("""
                UPDATE app_user
                SET status = :status
                WHERE user_id = :user_id
                  AND role = 'DRIVER'
            """),
            {"status": new_status, "user_id": user_id}
        )

        write_audit_log(
            category="ACCOUNT",
            actor_user_id=session["user_id"],
            target_user_id=user_id,
            success=True,
            detail={
                "action": "ADMIN_DRIVER_STATUS_CHANGE",
                "old_status": old_status,
                "new_status": new_status
            }
        )

        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.exception("Admin Driver status change failed")
        return "Unable to update Driver status.", 500

    flash("Driver status updated successfully.", "success")
    return redirect(url_for("admin_user_detail", user_id=user_id))


@app.post("/admin/users/<int:user_id>/organization")
def admin_change_driver_org(user_id):
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    if not valid_csrf_token():
        return "Invalid form token.", 400

    org_value = request.form.get("sponsor_org_id", "").strip()

    if org_value:
        try:
            sponsor_org_id = int(org_value)
        except ValueError:
            return "Invalid Sponsor Organization.", 400

        if sponsor_org_id <= 0:
            return "Invalid Sponsor Organization.", 400
    else:
        sponsor_org_id = None

    try:
        driver = db.session.execute(
            text("""
                SELECT user_id, status
                FROM app_user
                WHERE user_id = :user_id
                  AND role = 'DRIVER'
                FOR UPDATE
            """),
            {"user_id": user_id}
        ).mappings().first()

        if driver is None:
            db.session.rollback()
            return "Driver not found.", 404

        
        application = db.session.execute(
            text("""
                SELECT application_id, status
                FROM driver_application
                WHERE driver_user_id = :user_id
                ORDER BY created_at DESC, application_id DESC
                LIMIT 1
                FOR UPDATE
            """),
            {"user_id": user_id}
        ).mappings().first()

        if application is not None and application["status"] != "APPROVED":
            db.session.execute(
                text("""
                    UPDATE driver_application
                    SET status = 'APPROVED',
                        decided_by = :admin_id,
                        decided_at = CURRENT_TIMESTAMP
                    WHERE application_id = :application_id
                """),
                {
                    "admin_id": session["user_id"],
                    "application_id": application["application_id"]
                }
            )

        db.session.execute(
            text("""
                UPDATE app_user
                SET status = 'ACTIVE'
                WHERE user_id = :user_id
                  AND role = 'DRIVER'
            """),
            {"user_id": user_id}
        )


        profile = db.session.execute(
            text("""
                SELECT sponsor_org_id, point_balance
                FROM driver_profile
                WHERE user_id = :user_id
                FOR UPDATE
            """),
            {"user_id": user_id}
        ).mappings().first()

        old_org_id = profile["sponsor_org_id"] if profile else None

        if profile is None:
            db.session.execute(
                text("""
                    INSERT INTO driver_profile
                        (user_id, sponsor_org_id)
                    VALUES
                        (:user_id, :sponsor_org_id)
                """),
                {
                    "user_id": user_id,
                    "sponsor_org_id": sponsor_org_id
                }
            )
        else:
            db.session.execute(
                text("""
                    UPDATE driver_profile
                    SET sponsor_org_id = :sponsor_org_id
                    WHERE user_id = :user_id
                """),
                {
                    "user_id": user_id,
                    "sponsor_org_id": sponsor_org_id
                }
            )

        if sponsor_org_id is not None:
            db.session.execute(
                text("""
                    INSERT INTO driver_sponsor_membership
                        (driver_user_id, sponsor_org_id, status, point_balance)
                    VALUES
                        (:user_id, :sponsor_org_id, 'ACTIVE', 0)
                    ON DUPLICATE KEY UPDATE
                        status = 'ACTIVE',
                        updated_at = CURRENT_TIMESTAMP
                """),
                {
                    "user_id": user_id,
                    "sponsor_org_id": sponsor_org_id,
                }
            )
            sync_selected_driver_membership(user_id, sponsor_org_id)

            application = db.session.execute(
                text("""
                    SELECT application_id, status
                    FROM driver_application
                    WHERE driver_user_id = :user_id
                    ORDER BY created_at DESC, application_id DESC
                    LIMIT 1
                    FOR UPDATE
                """),
                {"user_id": user_id}
            ).mappings().first()

            if application is not None and application["status"] != "APPROVED":
                db.session.execute(
                    text("""
                        UPDATE driver_application
                        SET status = 'APPROVED',
                            decided_by = :admin_id,
                            decided_at = CURRENT_TIMESTAMP
                        WHERE application_id = :application_id
                    """),
                    {
                        "admin_id": session["user_id"],
                        "application_id": application["application_id"]
                    }
                )

            db.session.execute(
                text("""
                    UPDATE app_user
                    SET status = 'ACTIVE'
                    WHERE user_id = :user_id
                      AND role = 'DRIVER'
                """),
                {"user_id": user_id}
            )
        else:
            db.session.execute(
                text("""
                    UPDATE driver_profile
                    SET point_balance = 0
                    WHERE user_id = :user_id
                """),
                {"user_id": user_id}
            )

        write_audit_log(
            category="ACCOUNT",
            actor_user_id=session["user_id"],
            target_user_id=user_id,
            sponsor_org_id=sponsor_org_id,
            success=True,
            detail={
                "action": "ADMIN_DRIVER_ORG_CHANGE",
                "old_sponsor_org_id": old_org_id,
                "new_sponsor_org_id": sponsor_org_id,
                "profile_created": profile is None,
                "account_activated": True            }
        )

        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.exception("Admin Driver organization change failed")
        return "Unable to update Sponsor Organization.", 500

    flash("Sponsor Organization updated successfully.", "success")
    return redirect(url_for("admin_user_detail", user_id=user_id))



@app.post("/admin/users/<int:user_id>/delete")
def admin_delete_user(user_id):
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    if not valid_csrf_token():
        return "Invalid form token.", 400

    try:
        user = db.session.execute(
            text("""
                SELECT user_id, role, status
                FROM app_user
                WHERE user_id = :user_id
                  AND role IN ('DRIVER', 'SPONSOR')
                FOR UPDATE
            """),
            {"user_id": user_id}
        ).mappings().first()

        if user is None:
            db.session.rollback()
            return "Driver or Sponsor not found.", 404

        db.session.execute(
            text("""
                UPDATE app_user
                SET status = 'INACTIVE'
                WHERE user_id = :user_id
            """),
            {"user_id": user_id}
        )

        write_audit_log(
            category="ACCOUNT",
            actor_user_id=session["user_id"],
            target_user_id=user_id,
            success=True,
            detail={
                "action": "ADMIN_ACCOUNT_DEACTIVATION",
                "role": user["role"],
                "previous_status": user["status"]
            }
        )

        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.exception("Admin account deactivation failed")
        return "Unable to deactivate account.", 500

    flash("Account deactivated successfully.", "success")
    return redirect(url_for("admin_user_index"))


@app.post("/admin/users/<int:user_id>/impersonate")
def admin_start_impersonation(user_id):
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    if session.get("impersonator_admin_id") is not None:
        return "Already impersonating an account.", 403

    if not valid_csrf_token():
        return "Invalid form token.", 400

    target = db.session.execute(
        text("""
            SELECT
                u.user_id,
                u.role,
                u.status,
                CASE
                    WHEN u.role = 'DRIVER'
                        THEN dp.sponsor_org_id
                    ELSE u.sponsor_org_id
                END AS sponsor_org_id
            FROM app_user AS u
            LEFT JOIN driver_profile AS dp
                ON dp.user_id = u.user_id
            WHERE u.user_id = :user_id
        """),
        {"user_id": user_id}
    ).mappings().first()

    if target is None:
        return "User not found.", 404

    if target["role"] not in ("DRIVER", "SPONSOR"):
        return "This account cannot be impersonated.", 403

    if target["status"] != "ACTIVE":
        return "Only active accounts can be impersonated.", 403

    admin_id = session["user_id"]

    try:
        write_audit_log(
            category="IMPERSONATION",
            actor_user_id=admin_id,
            target_user_id=user_id,
            sponsor_org_id=target["sponsor_org_id"],
            success=True,
            reason="Admin started impersonation",
            detail={
                "action": "IMPERSONATION_STARTED",
                "impersonated_role": target["role"]
            }
        )
        db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception("Failed to audit impersonation start")
        return "Unable to start impersonation.", 500

    session["impersonator_admin_id"] = admin_id
    session["impersonated_user_detail_id"] = user_id
    session["user_id"] = target["user_id"]
    session["role"] = target["role"]
    session.pop("sponsor_org_id", None)

    if target["sponsor_org_id"] is not None:
        session["sponsor_org_id"] = target["sponsor_org_id"]

    return redirect(url_for(ROLE_HOME_PAGES[target["role"]]))


@app.post("/admin/stop-impersonation")
def admin_stop_impersonation():
    admin_id = session.get("impersonator_admin_id")

    if admin_id is None:
        return "No active impersonation.", 403

    if not valid_csrf_token():
        return "Invalid form token.", 400

    impersonated_user_id = session.get("user_id")
    sponsor_org_id = session.get("sponsor_org_id")

    try:
        write_audit_log(
            category="IMPERSONATION",
            actor_user_id=admin_id,
            target_user_id=impersonated_user_id,
            sponsor_org_id=sponsor_org_id,
            success=True,
            reason="Admin ended impersonation",
            detail={
                "action": "IMPERSONATION_ENDED"
            }
        )
        db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception("Failed to audit impersonation end")
        return "Unable to end impersonation.", 500

    user_detail_id = session.get("impersonated_user_detail_id")
    session.clear()
    session["user_id"] = admin_id
    session["role"] = "ADMIN"

    if user_detail_id is not None:
     return redirect(url_for("admin_user_detail", user_id=user_detail_id))

    return redirect(url_for("admin_home"))


@app.post("/admin/users/<int:user_id>/reset-password")
def admin_reset_user_password(user_id):
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    if not valid_csrf_token():
        return "Invalid form token.", 400

    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    if len(new_password) < 12:
        flash("Password must be at least 12 characters.", "error")
        return redirect(url_for("admin_user_detail", user_id=user_id))

    if len(new_password) > 1024:
        return "Password is too long.", 400

    if new_password != confirm_password:
        flash("Passwords do not match.", "error")
        return redirect(url_for("admin_user_detail", user_id=user_id))

    try:
        user = db.session.execute(
            text("""
                SELECT user_id, role, sponsor_org_id
                FROM app_user
                WHERE user_id = :user_id
                  AND role IN ('DRIVER', 'SPONSOR')
                FOR UPDATE
            """),
            {"user_id": user_id}
        ).mappings().first()

        if user is None:
            db.session.rollback()
            return "Driver or Sponsor account not found.", 404

        password_hash = generate_password_hash(new_password)

        db.session.execute(
            text("""
                UPDATE app_user
                SET password_hash = :password_hash
                WHERE user_id = :user_id
            """),
            {
                "password_hash": password_hash,
                "user_id": user_id
            }
        )

        write_audit_log(
            category="PASSWORD_CHANGE",
            actor_user_id=session["user_id"],
            target_user_id=user_id,
            sponsor_org_id=user["sponsor_org_id"],
            success=True,
            reason="Admin reset account password",
            detail={
                "action": "ADMIN_PASSWORD_RESET",
                "account_role": user["role"]
            }
        )

        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.exception("Admin password reset failed")
        return "Unable to reset account password.", 500

    flash("Account password reset successfully.", "success")
    return redirect(url_for("admin_user_detail", user_id=user_id))


@app.get("/admin/audit-logs")
def admin_audit_logs():
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    start_date = request.args.get("start_date", "").strip()
    end_date = request.args.get("end_date", "").strip()
    sort_order = request.args.get("sort", "newest")
    actor_search = request.args.get("actor", "").strip()
    category_filter = request.args.get("category", "").strip()

    if sort_order not in ("newest", "oldest"):
        sort_order = "newest"

    try:
        start = datetime.strptime(start_date, "%Y-%m-%d") if start_date else None
        end = datetime.strptime(end_date, "%Y-%m-%d") if end_date else None
    except ValueError:
        return "Invalid date.", 400

    if start and end and start > end:
        return "Start date cannot be after end date.", 400

    query = """
        SELECT
            a.audit_id,
            a.category,
            a.event_time,
            a.actor_user_id,
            a.target_user_id,
            a.sponsor_org_id,
            a.success,
            a.reason,
            a.detail,
            actor.email AS actor_email,
            target.email AS target_email
        FROM audit_log a
        LEFT JOIN app_user actor
            ON actor.user_id = a.actor_user_id
        LEFT JOIN app_user target
            ON target.user_id = a.target_user_id
        WHERE 1 = 1
    """

    params = {}

    if actor_search:
        query += """
            AND (
                actor.email LIKE :actor_search
                OR a.username_attempted LIKE :actor_search
                OR CAST(a.actor_user_id AS CHAR) = :actor_id
            )
        """
        params["actor_search"] = f"%{actor_search}%"
        params["actor_id"] = actor_search

    valid_categories = (
        "APPLICATION",
        "POINT_CHANGE",
        "PASSWORD_CHANGE",
        "LOGIN_ATTEMPT",
        "ACCOUNT",
        "IMPERSONATION",
        "ORDER"
    )

    if category_filter:
        if category_filter not in valid_categories:
            return "Invalid category.", 400

        query += " AND a.category = :category"
        params["category"] = category_filter

    if start:
        query += " AND a.event_time >= :start_date"
        params["start_date"] = start

    if end:
        query += " AND a.event_time < :end_date"
        params["end_date"] = end + timedelta(days=1)

    direction = "ASC" if sort_order == "oldest" else "DESC"

    query += f"""
        ORDER BY a.event_time {direction}, a.audit_id {direction}
        LIMIT 200
    """

    logs = db.session.execute(
        text(query), params
    ).mappings().all()

    return render_template(
        "admin_audit_logs.html",
        logs=logs,
        start_date=start_date,
        end_date=end_date,
        sort_order=sort_order,
        actor_search=actor_search,
        category_filter=category_filter
    )

 
@app.route("/admin/organizations/<int:sponsor_org_id>")
def admin_organization_detail(sponsor_org_id):
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    organization = db.session.execute(
        text(
            """
            SELECT
                sponsor_org_id,
                name,
                contact_email,
                phone,
                point_dollar_value,
                created_at

            FROM sponsor_org

            WHERE sponsor_org_id = :sponsor_org_id
            """
        ),
        {"sponsor_org_id": sponsor_org_id}
    ).mappings().first()

    if organization is None:
        return "Sponsor organization not found.", 404

    return render_template(
        "admin_organization_detail.html",
        organization=organization
    )

@app.route("/admin/create-driver", methods=["GET", "POST"])
def admin_create_driver():
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    message = None

    # Get all active sponsor organizations for the dropdown
    sponsors = db.session.execute(
        text(
            """
            SELECT sponsor_org_id, name
            FROM sponsor_org
            WHERE status = 'ACTIVE'
            ORDER BY name
            """
        )
    ).mappings().all()

    if request.method == "POST":
        first_name = request.form.get("first_name", "").strip()
        last_name = request.form.get("last_name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        shipping_address = request.form.get("shipping_address", "").strip()
        sponsor_org_id = request.form.get("sponsor_org_id")

        # Make sure the email is not already being used
        existing_user = db.session.execute(
            text(
                """
                SELECT user_id
                FROM app_user
                WHERE email = :email
                """
            ),
            {"email": email}
        ).mappings().first()

        if existing_user:
            message = "An account with that email already exists."

        elif len(password) < 8:
            message = "Password must be at least 8 characters."

        else:
            password_hash = generate_password_hash(password)

            try:
                # Create the app_user account
                result = db.session.execute(
                    text(
                        """
                        INSERT INTO app_user
                            (role, email, password_hash, first_name,
                             last_name, phone, status)
                        VALUES
                            ('DRIVER', :email, :password_hash, :first_name,
                             :last_name, :phone, 'ACTIVE')
                        """
                    ),
                    {
                        "email": email,
                        "password_hash": password_hash,
                        "first_name": first_name,
                        "last_name": last_name,
                        "phone": phone or None
                    }
                )

                # Get the new driver's user_id
                new_user_id = result.lastrowid

                # Create the driver's profile
                db.session.execute(
                    text(
                        """
                        INSERT INTO driver_profile
                            (user_id, sponsor_org_id, point_balance,
                             shipping_address)
                        VALUES
                            (:user_id, :sponsor_org_id, 0,
                             :shipping_address)
                        """
                    ),
                    {
                        "user_id": new_user_id,
                        "sponsor_org_id": sponsor_org_id,
                        "shipping_address": shipping_address or None
                    }
                )

                db.session.execute(
                    text(
                        """
                        INSERT INTO driver_sponsor_membership
                            (driver_user_id, sponsor_org_id,
                             status, point_balance)
                        VALUES
                            (:user_id, :sponsor_org_id, 'ACTIVE', 0)
                        """
                    ),
                    {
                        "user_id": new_user_id,
                        "sponsor_org_id": sponsor_org_id,
                    },
                )

                db.session.commit()
                message = "Driver created successfully."

            except Exception:
                db.session.rollback()
                app.logger.exception("Error creating driver")
                message = "Unable to create driver."

    return render_template(
        "admin_create_driver.html",
        sponsors=sponsors,
        message=message
    )
    
@app.route("/admin/create-admin", methods=["GET", "POST"])
def admin_create_admin():
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    message = None

    if request.method == "POST":
        first_name = request.form.get("first_name", "").strip()
        last_name = request.form.get("last_name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")

        # Check whether the email already exists
        existing_user = db.session.execute(
            text(
                """
                SELECT user_id
                FROM app_user
                WHERE email = :email
                """
            ),
            {"email": email}
        ).mappings().first()

        if existing_user:
            message = "An account with that email already exists."

        elif len(password) < 8:
            message = "Password must be at least 8 characters."

        else:
            password_hash = generate_password_hash(password)

            try:
                db.session.execute(
                    text(
                        """
                        INSERT INTO app_user
                            (role, email, password_hash,
                             first_name, last_name, phone, status)
                        VALUES
                            ('ADMIN', :email, :password_hash,
                             :first_name, :last_name, :phone, 'ACTIVE')
                        """
                    ),
                    {
                        "email": email,
                        "password_hash": password_hash,
                        "first_name": first_name,
                        "last_name": last_name,
                        "phone": phone or None
                    }
                )

                db.session.commit()
                message = "Admin created successfully."

            except Exception:
                db.session.rollback()
                app.logger.exception("Error creating admin")
                message = "Unable to create admin."

    return render_template(
        "admin_create_admin.html",
        message=message
    )

@app.route("/admin/create-sponsor", methods=["GET", "POST"])
def admin_create_sponsor():
    if session.get("user_id") is None:
        return redirect(url_for("login"))

    if session.get("role") != "ADMIN":
        return "Access denied.", 403

    message = None

    # Get existing active sponsor organizations
    organizations = db.session.execute(
        text(
            """
            SELECT sponsor_org_id, name
            FROM sponsor_org
            WHERE status = 'ACTIVE'
            ORDER BY name
            """
        )
    ).mappings().all()

    if request.method == "POST":
        first_name = request.form.get("first_name", "").strip()
        last_name = request.form.get("last_name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        organization_option = request.form.get("organization_option")

        existing_user = db.session.execute(
            text(
                """
                SELECT user_id
                FROM app_user
                WHERE email = :email
                """
            ),
            {"email": email}
        ).mappings().first()

        if existing_user:
            message = "An account with that email already exists."

        elif len(password) < 8:
            message = "Password must be at least 8 characters."

        else:
            password_hash = generate_password_hash(password)

            try:
                # Create a new organization if NEW was selected
                if organization_option == "NEW":
                    organization_name = request.form.get(
                        "organization_name", ""
                    ).strip()

                    point_dollar_value = request.form.get(
                        "point_dollar_value", "0.0100"
                    )

                    if not organization_name:
                        return render_template(
                            "admin_create_sponsor.html",
                            organizations=organizations,
                            message="Organization name is required."
                        )

                    result = db.session.execute(
                        text(
                            """
                            INSERT INTO sponsor_org
                                (name, contact_email, phone,
                                 point_dollar_value, status)
                            VALUES
                                (:name, :contact_email, :phone,
                                 :point_dollar_value, 'ACTIVE')
                            """
                        ),
                        {
                            "name": organization_name,
                            "contact_email": email,
                            "phone": phone or None,
                            "point_dollar_value": point_dollar_value
                        }
                    )

                    sponsor_org_id = result.lastrowid

                else:
                    # Use the existing organization
                    sponsor_org_id = organization_option

                # Create the Sponsor account
                db.session.execute(
                    text(
                        """
                        INSERT INTO app_user
                            (role, email, password_hash,
                             first_name, last_name, phone,
                             status, sponsor_org_id)
                        VALUES
                            ('SPONSOR', :email, :password_hash,
                             :first_name, :last_name, :phone,
                             'ACTIVE', :sponsor_org_id)
                        """
                    ),
                    {
                        "email": email,
                        "password_hash": password_hash,
                        "first_name": first_name,
                        "last_name": last_name,
                        "phone": phone or None,
                        "sponsor_org_id": sponsor_org_id
                    }
                )

                db.session.commit()
                message = "Sponsor created successfully."

            except Exception:
                db.session.rollback()
                app.logger.exception("Error creating sponsor")
                message = "Unable to create sponsor."

    return render_template(
        "admin_create_sponsor.html",
        organizations=organizations,
        message=message
    )
# 25135 - User Profile Editing and Saving

@app.route("/sponsor/profile", methods=["GET", "POST"])
@sponsor_required
def sponsor_profile():
    message = None
    edit_mode = request.args.get("edit") == "1"

    if request.method == "POST":
        first_name = request.form.get("first_name", "").strip()
        last_name = request.form.get("last_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()

        if not first_name or not last_name or not email:
            message = "First name, last name, and email are required."
        else:
            try:
                db.session.execute(
                    text(
                        """
                        UPDATE app_user
                        SET first_name = :first_name,
                            last_name = :last_name,
                            email = :email,
                            phone = :phone
                        WHERE user_id = :user_id
                          AND role = 'SPONSOR'
                        """
                    ),
                    {
                        "first_name": first_name,
                        "last_name": last_name,
                        "email": email,
                        "phone": phone if phone else None,
                        "user_id": session["user_id"],
                    },
                )

                db.session.commit()
                message = "Profile updated successfully."

            except Exception:
                db.session.rollback()
                app.logger.exception("Sponsor profile update failed")
                message = "Unable to update profile. Please try again."

    user = db.session.execute(
        text(
            """
            SELECT user_id, email, first_name, last_name, phone
            FROM app_user
            WHERE user_id = :user_id
              AND role = 'SPONSOR'
            """
        ),
        {"user_id": session["user_id"]},
    ).mappings().first()

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    return render_template(
        "sponsor_profile.html",
        user=user,
        message=message,
        edit_mode=edit_mode
    )


# 25136 - Organization Profile Editing and Saving

@app.route("/sponsor/organization", methods=["GET", "POST"])
@sponsor_required
def sponsor_organization():
    message = None
    edit_mode = request.args.get("edit") == "1"

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        contact_email = request.form.get("contact_email", "").strip().lower()
        phone = request.form.get("phone", "").strip()

        if not name or not contact_email:
            message = "Organization name and contact email are required."
        else:
            try:
                db.session.execute(
                    text(
                        """
                        UPDATE sponsor_org
                        SET name = :name,
                            contact_email = :contact_email,
                            phone = :phone
                        WHERE sponsor_org_id = :sponsor_org_id
                        """
                    ),
                    {
                        "name": name,
                        "contact_email": contact_email,
                        "phone": phone if phone else None,
                        "sponsor_org_id": session["sponsor_org_id"],
                    },
                )

                db.session.commit()
                message = "Organization profile updated successfully."

            except Exception:
                db.session.rollback()
                app.logger.exception("Sponsor organization update failed")
                message = "Unable to update organization profile. Please try again."

    organization = db.session.execute(
        text(
            """
            SELECT sponsor_org_id, name, contact_email,
                   phone, point_dollar_value, status
            FROM sponsor_org
            WHERE sponsor_org_id = :sponsor_org_id
            """
        ),
        {"sponsor_org_id": session["sponsor_org_id"]},
    ).mappings().first()

    if organization is None:
        return "Organization not found.", 404

    return render_template(
        "sponsor_organization.html",
        organization=organization,
        message=message,
        edit_mode=edit_mode
    )

@app.get("/sponsor/logout")
def sponsor_logout():
    session.clear()

    return redirect(url_for("login"))

# 25137 - Sponsor Create New Driver
@app.route("/sponsor/drivers/create", methods=["GET", "POST"])
@sponsor_required
def sponsor_create_driver():
    message = None

    if request.method == "POST":
        first_name = request.form.get("first_name", "").strip()
        last_name = request.form.get("last_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        shipping_address = request.form.get("shipping_address", "").strip()

        if not first_name or not last_name or not email or not password:
            message = "First name, last name, email, and password are required."

        elif len(password) < 8:
            message = "Password must be at least 8 characters."

        else:
            try:
                # Make sure the email is not already being used.
                existing_user = db.session.execute(
                    text(
                        """
                        SELECT user_id
                        FROM app_user
                        WHERE email = :email
                        """
                    ),
                    {"email": email},
                ).first()

                if existing_user is not None:
                    message = "A user with that email already exists."

                else:
                    # Create the driver's user account.
                    result = db.session.execute(
                        text(
                            """
                            INSERT INTO app_user
                                (role,
                                 email,
                                 password_hash,
                                 first_name,
                                 last_name,
                                 phone,
                                 status,
                                 sponsor_org_id)
                            VALUES
                                ('DRIVER',
                                 :email,
                                 :password_hash,
                                 :first_name,
                                 :last_name,
                                 :phone,
                                 'ACTIVE',
                                 :sponsor_org_id)
                            """
                        ),
                        {
                            "email": email,
                            "password_hash": generate_password_hash(password),
                            "first_name": first_name,
                            "last_name": last_name,
                            "phone": phone if phone else None,
                            "sponsor_org_id": session["sponsor_org_id"],
                        },
                    )

                    driver_user_id = result.lastrowid

                    # Create the driver's profile and connect it to this sponsor.
                    db.session.execute(
                        text(
                            """
                            INSERT INTO driver_profile
                                (user_id,
                                 sponsor_org_id,
                                 point_balance,
                                 shipping_address)
                            VALUES
                                (:user_id,
                                 :sponsor_org_id,
                                 0,
                                 :shipping_address)
                            """
                        ),
                        {
                            "user_id": driver_user_id,
                            "sponsor_org_id": session["sponsor_org_id"],
                            "shipping_address": (
                                shipping_address if shipping_address else None
                            ),
                        },
                    )

                    db.session.execute(
                        text(
                            """
                            INSERT INTO driver_sponsor_membership
                                (driver_user_id, sponsor_org_id,
                                 status, point_balance)
                            VALUES
                                (:user_id, :sponsor_org_id, 'ACTIVE', 0)
                            """
                        ),
                        {
                            "user_id": driver_user_id,
                            "sponsor_org_id": session["sponsor_org_id"],
                        },
                    )

                    db.session.commit()
                    message = "Driver created successfully."

            except Exception:
                db.session.rollback()
                app.logger.exception("Driver creation failed")
                message = "Unable to create driver. Please try again."

    return render_template(
        "sponsor_create_driver.html",
        message=message
    )

# 25139 - Sponsor Create Another Sponsor User
@app.route("/sponsor/users/create", methods=["GET", "POST"])
@sponsor_required
def sponsor_create_user():
    message = None

    if request.method == "POST":
        first_name = request.form.get("first_name", "").strip()
        last_name = request.form.get("last_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")

        if not first_name or not last_name or not email or not password:
            message = "First name, last name, email, and password are required."

        elif len(password) < 8:
            message = "Password must be at least 8 characters."

        else:
            try:
                existing_user = db.session.execute(
                    text(
                        """
                        SELECT user_id
                        FROM app_user
                        WHERE email = :email
                        """
                    ),
                    {"email": email},
                ).first()

                if existing_user is not None:
                    message = "A user with that email already exists."

                else:
                    db.session.execute(
                        text(
                            """
                            INSERT INTO app_user
                                (role,
                                 email,
                                 password_hash,
                                 first_name,
                                 last_name,
                                 phone,
                                 status,
                                 sponsor_org_id)
                            VALUES
                                ('SPONSOR',
                                 :email,
                                 :password_hash,
                                 :first_name,
                                 :last_name,
                                 :phone,
                                 'ACTIVE',
                                 :sponsor_org_id)
                            """
                        ),
                        {
                            "email": email,
                            "password_hash": generate_password_hash(password),
                            "first_name": first_name,
                            "last_name": last_name,
                            "phone": phone if phone else None,
                            "sponsor_org_id": session["sponsor_org_id"],
                        },
                    )

                    db.session.commit()
                    message = "Sponsor user created successfully."

            except Exception:
                db.session.rollback()
                app.logger.exception("Sponsor user creation failed")
                message = "Unable to create sponsor user. Please try again."

    return render_template(
        "sponsor_create_user.html",
        message=message
    )

# Driver Application
@app.route("/apply", methods=["GET", "POST"])
def driver_apply():
    message = None

    saved_application = None
    saved_license = ""

    if session.get("role") == "DRIVER" and session.get("user_id"):
        saved_application = db.session.execute(
            text(
                """
                SELECT
                    u.first_name,
                    u.last_name,
                    u.email,
                    u.phone,
                    GROUP_CONCAT(da.sponsor_org_id ORDER BY da.sponsor_org_id)
                        AS sponsor_org_ids,
                    MAX(da.reason) AS reason
                FROM app_user u
                JOIN driver_application da
                    ON da.driver_user_id = u.user_id
                WHERE u.user_id = :user_id
                  AND da.status = 'INCOMPLETE'
                GROUP BY u.user_id, u.first_name, u.last_name,
                         u.email, u.phone
                """
            ),
            {"user_id": session["user_id"]},
        ).mappings().first()

        if saved_application and saved_application["reason"]:
            if saved_application["reason"].endswith("YES"):
                saved_license = "YES"
            elif saved_application["reason"].endswith("NO"):
                saved_license = "NO"

    organizations = db.session.execute(
        text(
            """
            SELECT sponsor_org_id, name
            FROM sponsor_org
            WHERE status = 'ACTIVE'
            ORDER BY name
            """
        )
    ).mappings().all()

    if request.method == "POST":
        action = request.form.get("action", "submit")

        first_name = request.form.get("first_name", "").strip()
        last_name = request.form.get("last_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        has_license = request.form.get("has_license", "")
        sponsor_org_ids = request.form.getlist("sponsor_org_ids")
        if not sponsor_org_ids:
            legacy_sponsor_org_id = request.form.get("sponsor_org_id", "")
            if legacy_sponsor_org_id:
                sponsor_org_ids = [legacy_sponsor_org_id]
        valid_organization_ids = {
            str(organization["sponsor_org_id"])
            for organization in organizations
        }
        sponsor_org_ids = list(dict.fromkeys(sponsor_org_ids))
        sponsors_are_valid = (
            bool(sponsor_org_ids)
            and all(value in valid_organization_ids for value in sponsor_org_ids)
        )
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if action == "save" and (
            not first_name
            or not last_name
            or not email
            or not sponsors_are_valid
            or (saved_application is None and not password)
            or (saved_application is None and not confirm_password)
        ):
            message = (
                "First name, last name, email, organization, password, "
                "and password confirmation are required to save your application."
            )

        elif action == "submit" and (
            not first_name
            or not last_name
            or not email
            or not phone
            or not has_license
            or not sponsors_are_valid
            or (saved_application is None and not password)
            or (saved_application is None and not confirm_password)
        ):
            message = "Please complete all fields."

        elif saved_application is None and password != confirm_password:
            message = "Passwords do not match."

        elif saved_application is None and get_password_validation_errors(password):
            message = format_password_validation_errors(
                get_password_validation_errors(password)
            )

        else:
            application_status = (
                "INCOMPLETE" if action == "save" else "PENDING"
            )
            primary_sponsor_org_id = sponsor_org_ids[0]

            try:
                if saved_application is not None:
                    driver_user_id = session["user_id"]

                    db.session.execute(
                        text(
                            """
                            UPDATE app_user
                            SET first_name = :first_name,
                                last_name = :last_name,
                                email = :email,
                                phone = :phone,
                                sponsor_org_id = :sponsor_org_id
                            WHERE user_id = :user_id
                            """
                        ),
                        {
                            "first_name": first_name,
                            "last_name": last_name,
                            "email": email,
                            "phone": phone,
                            "sponsor_org_id": primary_sponsor_org_id,
                            "user_id": driver_user_id,
                        },
                    )

                    db.session.execute(
                        text(
                            """
                            DELETE FROM driver_application
                            WHERE driver_user_id = :driver_user_id
                              AND status = 'INCOMPLETE'
                            """
                        ),
                        {
                            "driver_user_id": driver_user_id,
                        },
                    )

                    for sponsor_org_id in sponsor_org_ids:
                        db.session.execute(
                            text(
                                """
                                INSERT INTO driver_application
                                    (driver_user_id, sponsor_org_id,
                                     status, reason)
                                VALUES
                                    (:driver_user_id, :sponsor_org_id,
                                     :application_status, :reason)
                                """
                            ),
                            {
                                "driver_user_id": driver_user_id,
                                "sponsor_org_id": sponsor_org_id,
                                "application_status": application_status,
                                "reason": "Valid driver's license: " + has_license,
                            },
                        )

                    db.session.commit()

                    if action == "save":
                        message = (
                            "Application saved successfully. "
                            "You can log back in later to finish your application."
                        )
                    else:
                        return redirect(url_for("application_status"))

                else:
                    existing_user = db.session.execute(
                        text(
                            """
                            SELECT user_id
                            FROM app_user
                            WHERE email = :email
                            """
                        ),
                        {"email": email},
                    ).first()

                    if existing_user is not None:
                        message = "An account with that email already exists."

                    else:
                        result = db.session.execute(
                            text(
                                """
                                INSERT INTO app_user
                                    (role,
                                     email,
                                     password_hash,
                                     first_name,
                                     last_name,
                                     phone,
                                     status,
                                     sponsor_org_id)
                                VALUES
                                    ('DRIVER',
                                     :email,
                                     :password_hash,
                                     :first_name,
                                     :last_name,
                                     :phone,
                                     'PENDING',
                                     :sponsor_org_id)
                                """
                            ),
                            {
                                "email": email,
                                "password_hash": generate_password_hash(password),
                                "first_name": first_name,
                                "last_name": last_name,
                                "phone": phone,
                                "sponsor_org_id": primary_sponsor_org_id,
                            },
                        )

                        driver_user_id = result.lastrowid

                        for sponsor_org_id in sponsor_org_ids:
                            db.session.execute(
                                text(
                                    """
                                    INSERT INTO driver_application
                                        (driver_user_id, sponsor_org_id,
                                         status, reason)
                                    VALUES
                                        (:driver_user_id, :sponsor_org_id,
                                         :application_status, :reason)
                                    """
                                ),
                                {
                                    "driver_user_id": driver_user_id,
                                    "sponsor_org_id": sponsor_org_id,
                                    "application_status": application_status,
                                    "reason": "Valid driver's license: " + has_license,
                                },
                            )

                        db.session.commit()

                        if action == "save":
                            message = (
                                "Application saved successfully. "
                                "You can log back in later to finish your application."
                            )
                        else:
                            message = (
                                "Application submitted successfully. "
                                "You can now use your login information "
                                "to check your application status."
                            )

            except Exception:
                db.session.rollback()
                app.logger.exception("Driver application submission failed")
                message = (
                    "Unable to save or submit application. "
                    "Please try again."
                )

    return render_template(
        "driver_apply.html",
        organizations=organizations,
        message=message,
        saved_application=saved_application,
        saved_license=saved_license,
        password_requirements=get_password_requirements(),
    )

@app.route("/application/status")
def application_status():

    if "user_id" not in session:
        return redirect(url_for("login"))

    application_result = db.session.execute(
        text(
            """
            SELECT a.status,
                   a.decision_reason,
                   o.name AS organization_name
            FROM driver_application a
            JOIN sponsor_org o
              ON a.sponsor_org_id = o.sponsor_org_id
            WHERE a.driver_user_id = :user_id
            ORDER BY a.created_at DESC
            """
        ),
        {
            "user_id": session["user_id"]
        },
    ).mappings()
    applications = application_result.all()
    if not isinstance(applications, list):
        # Retain compatibility with lightweight database fakes used by the
        # project's route tests while production SQLAlchemy returns a list.
        first_application = application_result.first()
        applications = [first_application] if first_application else []

    if not applications:
        return redirect(url_for("login"))

    # Drivers with at least one approved sponsor can use the dashboard.
    if any(application["status"] == "APPROVED" for application in applications):
        return redirect(url_for("driver_dashboard"))

    return render_template(
        "application_status.html",
        applications=applications,
        application=applications[0],
    )

# 25141 / 25142 - Sponsor Driver Application Management
@app.route("/sponsor/applications")
@sponsor_required
def sponsor_applications():

    applications = db.session.execute(
        text(
            """
            SELECT a.application_id,
                   a.status AS application_status,
                   a.reason,
                   a.created_at,
                   u.first_name,
                   u.last_name,
                   u.email,
                   u.phone
            FROM driver_application a
            JOIN app_user u
              ON a.driver_user_id = u.user_id
            WHERE a.sponsor_org_id = :sponsor_org_id
            ORDER BY a.created_at DESC
            """
        ),
        {
            "sponsor_org_id": session["sponsor_org_id"]
        },
    ).mappings().all()

    return render_template(
        "sponsor_applications.html",
        applications=applications
    )

# 25141 - Approve Driver Application
@app.post("/sponsor/applications/<int:application_id>/approve")
@sponsor_required
def sponsor_approve_application(application_id):

    application = db.session.execute(
        text(
            """
            SELECT application_id, driver_user_id
            FROM driver_application
            WHERE application_id = :application_id
              AND sponsor_org_id = :sponsor_org_id
              AND status = 'PENDING'
            """
        ),
        {
            "application_id": application_id,
            "sponsor_org_id": session["sponsor_org_id"],
        },
    ).mappings().first()

    if application is None:
        return "Application not found.", 404

    try:
        # Approve the application.
        db.session.execute(
            text(
                """
                UPDATE driver_application
                SET status = 'APPROVED',
                    decided_by = :decided_by,
                    decided_at = CURRENT_TIMESTAMP
                WHERE application_id = :application_id
                """
            ),
            {
                "decided_by": session["user_id"],
                "application_id": application_id,
            },
        )

        # Create the driver's profile so they can use normal driver features.
        db.session.execute(
            text(
                """
                INSERT INTO driver_profile
                    (user_id,
                     sponsor_org_id,
                     point_balance)
                VALUES
                    (:driver_user_id,
                     :sponsor_org_id,
                     0)
                ON DUPLICATE KEY UPDATE user_id = VALUES(user_id)
                """
            ),
            {
                "driver_user_id": application["driver_user_id"],
                "sponsor_org_id": session["sponsor_org_id"],
            },
        )

        # Create or reactivate this sponsor-specific membership without
        # changing balances held with any other sponsor.
        db.session.execute(
            text(
                """
                INSERT INTO driver_sponsor_membership
                    (driver_user_id, sponsor_org_id, status, point_balance)
                VALUES
                    (:driver_user_id, :sponsor_org_id, 'ACTIVE', 0)
                ON DUPLICATE KEY UPDATE
                    status = 'ACTIVE',
                    updated_at = CURRENT_TIMESTAMP
                """
            ),
            {
                "driver_user_id": application["driver_user_id"],
                "sponsor_org_id": session["sponsor_org_id"],
            },
        )

        # Activate the driver's account.
        db.session.execute(
            text(
                """
                UPDATE app_user
                SET status = 'ACTIVE'
                WHERE user_id = :driver_user_id
                  AND role = 'DRIVER'
                """
            ),
            {
                "driver_user_id": application["driver_user_id"]
            },
        )

        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.exception("Driver application approval failed")
        return "Unable to approve application.", 500

    return redirect(url_for("sponsor_applications"))


# 25142 - Reject Driver Application
@app.post("/sponsor/applications/<int:application_id>/reject")
@sponsor_required
def sponsor_reject_application(application_id):

    decision_reason = request.form.get("decision_reason", "").strip()

    if not decision_reason:
        return "A rejection reason is required.", 400

    application = db.session.execute(
        text(
            """
            SELECT application_id, driver_user_id
            FROM driver_application
            WHERE application_id = :application_id
              AND sponsor_org_id = :sponsor_org_id
              AND status = 'PENDING'
            """
        ),
        {
            "application_id": application_id,
            "sponsor_org_id": session["sponsor_org_id"],
        },
    ).mappings().first()

    if application is None:
        return "Application not found.", 404

    try:
        db.session.execute(
            text(
                """
                UPDATE driver_application
                SET status = 'REJECTED',
                    decision_reason = :decision_reason,
                    decided_by = :decided_by,
                    decided_at = CURRENT_TIMESTAMP
                WHERE application_id = :application_id
                """
            ),
            {
                "decision_reason": decision_reason,
                "decided_by": session["user_id"],
                "application_id": application_id,
            },
        )

        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.exception("Driver application rejection failed")
        return "Unable to reject application.", 500

    return redirect(url_for("sponsor_applications"))

# 25158 - Sponsor Management and Points - Driver Data
@app.get("/sponsor/drivers")
@sponsor_required
def sponsor_drivers():
    drivers = db.session.execute(
        text(
            """
            SELECT u.user_id,
                   u.first_name,
                   u.last_name,
                   u.email,
                   u.phone,
                   u.status,
                   dsm.point_balance,
                   dp.shipping_address
            FROM app_user u
            JOIN driver_sponsor_membership dsm
              ON u.user_id = dsm.driver_user_id
            JOIN driver_profile dp
              ON u.user_id = dp.user_id
            WHERE dsm.sponsor_org_id = :sponsor_org_id
              AND dsm.status = 'ACTIVE'
              AND u.role = 'DRIVER'
            ORDER BY u.last_name, u.first_name
            """
        ),
        {
            "sponsor_org_id": session["sponsor_org_id"]
        },
    ).mappings().all()

    return render_template(
        "sponsor_drivers.html",
        drivers=drivers
    )

# 25143 - Sponsor Edit Driver Information
@app.route("/sponsor/drivers/<int:driver_user_id>/edit", methods=["GET", "POST"])
@sponsor_required
def sponsor_edit_driver(driver_user_id):
    message = None

    # Make sure the driver belongs to the logged-in sponsor.
    driver = db.session.execute(
        text(
            """
            SELECT u.user_id,
                   u.first_name,
                   u.last_name,
                   u.email,
                   u.phone,
                   dp.shipping_address
            FROM app_user u
            JOIN driver_sponsor_membership dsm
              ON u.user_id = dsm.driver_user_id
            JOIN driver_profile dp
              ON u.user_id = dp.user_id
            WHERE u.user_id = :driver_user_id
              AND dsm.sponsor_org_id = :sponsor_org_id
              AND dsm.status = 'ACTIVE'
              AND u.role = 'DRIVER'
            """
        ),
        {
            "driver_user_id": driver_user_id,
            "sponsor_org_id": session["sponsor_org_id"],
        },
    ).mappings().first()

    if driver is None:
        return "Driver not found.", 404

    if request.method == "POST":
        first_name = request.form.get("first_name", "").strip()
        last_name = request.form.get("last_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        shipping_address = request.form.get("shipping_address", "").strip()

        if not first_name or not last_name or not email:
            message = "First name, last name, and email are required."
        else:
            try:
                db.session.execute(
                    text(
                        """
                        UPDATE app_user
                        SET first_name = :first_name,
                            last_name = :last_name,
                            email = :email,
                            phone = :phone
                        WHERE user_id = :driver_user_id
                          AND role = 'DRIVER'
                        """
                    ),
                    {
                        "first_name": first_name,
                        "last_name": last_name,
                        "email": email,
                        "phone": phone if phone else None,
                        "driver_user_id": driver_user_id,
                    },
                )

                db.session.execute(
                    text(
                        """
                        UPDATE driver_profile
                        SET shipping_address = :shipping_address
                        WHERE user_id = :driver_user_id
                        """
                    ),
                    {
                        "shipping_address": (
                            shipping_address if shipping_address else None
                        ),
                        "driver_user_id": driver_user_id,
                    },
                )

                db.session.commit()

                return redirect(url_for("sponsor_drivers"))

            except Exception:
                db.session.rollback()
                app.logger.exception("Sponsor driver update failed")
                message = "Unable to update driver. Please try again."

    return render_template(
        "sponsor_edit_driver.html",
        driver=driver,
        message=message
    )

# 25161 - Sponsor Remove Driver From Organization
@app.post("/sponsor/drivers/<int:driver_user_id>/remove")
@sponsor_required
def sponsor_remove_driver(driver_user_id):
    sponsor_org_id = session["sponsor_org_id"]

    # Make sure this driver belongs to the logged-in sponsor organization.
    driver = db.session.execute(
        text(
            """
            SELECT u.user_id, dp.sponsor_org_id AS selected_sponsor_org_id,
                   so.name AS sponsor_name
            FROM app_user u
            JOIN driver_sponsor_membership dsm
              ON dsm.driver_user_id = u.user_id
            JOIN driver_profile dp
              ON dp.user_id = u.user_id
            JOIN sponsor_org so
              ON so.sponsor_org_id = dsm.sponsor_org_id
            WHERE u.user_id = :driver_user_id
              AND dsm.sponsor_org_id = :sponsor_org_id
              AND dsm.status = 'ACTIVE'
              AND u.role = 'DRIVER'
              AND u.status = 'ACTIVE'
            """
        ),
        {
            "driver_user_id": driver_user_id,
            "sponsor_org_id": sponsor_org_id,
        },
    ).mappings().first()

    if driver is None:
        return "Driver not found.", 404

    try:
        # Remove only this sponsor relationship. Other sponsor memberships
        # and their balances remain available to the driver.
        db.session.execute(
            text(
                """
                UPDATE driver_sponsor_membership
                SET status = 'REMOVED', updated_at = CURRENT_TIMESTAMP
                WHERE driver_user_id = :driver_user_id
                  AND sponsor_org_id = :sponsor_org_id
                """
            ),
            {
                "driver_user_id": driver_user_id,
                "sponsor_org_id": sponsor_org_id,
            },
        )

        create_driver_notification(
            driver_user_id=driver_user_id,
            sponsor_org_id=sponsor_org_id,
            notification_type="SPONSOR_REMOVAL",
            title="Sponsor membership ended",
            message=(
                f"{driver['sponsor_name']} removed you from its sponsor "
                "program. Your other sponsor programs are unchanged."
            ),
        )

        write_audit_log(
            category="ACCOUNT",
            actor_user_id=get_audit_actor_id(),
            target_user_id=driver_user_id,
            sponsor_org_id=sponsor_org_id,
            success=True,
            reason="Sponsor removed driver membership",
            detail={
                "action": "SPONSOR_MEMBERSHIP_REMOVED",
                "membership_status": "REMOVED",
                "mandatory_alert_created": True,
            },
        )

        if driver["selected_sponsor_org_id"] == sponsor_org_id:
            replacement = db.session.execute(
                text(
                    """
                    SELECT sponsor_org_id
                    FROM driver_sponsor_membership
                    WHERE driver_user_id = :driver_user_id
                      AND status = 'ACTIVE'
                    ORDER BY joined_at, sponsor_org_id
                    LIMIT 1
                    """
                ),
                {"driver_user_id": driver_user_id},
            ).scalar()

            if replacement is not None:
                sync_selected_driver_membership(driver_user_id, replacement)
            else:
                db.session.execute(
                    text(
                        """
                        UPDATE driver_profile
                        SET sponsor_org_id = NULL, point_balance = 0
                        WHERE user_id = :driver_user_id
                        """
                    ),
                    {"driver_user_id": driver_user_id},
                )
                db.session.execute(
                    text(
                        """
                        UPDATE app_user
                        SET status = 'INACTIVE'
                        WHERE user_id = :driver_user_id
                          AND role = 'DRIVER'
                        """
                    ),
                    {"driver_user_id": driver_user_id},
                )

        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.exception("Sponsor driver removal failed")
        return "Unable to remove driver. Please try again.", 500

    return redirect(url_for("sponsor_drivers"))

# 25150 - Sponsor Assume Driver Identity
@app.post("/sponsor/drivers/<int:driver_user_id>/impersonate")
@sponsor_required
def sponsor_impersonate_driver(driver_user_id):
    sponsor_org_id = session["sponsor_org_id"]

    # Make sure the driver belongs to this sponsor and is active.
    driver = db.session.execute(
        text(
            """
            SELECT u.user_id
            FROM app_user u
            JOIN driver_sponsor_membership dsm
              ON dsm.driver_user_id = u.user_id
            WHERE u.user_id = :driver_user_id
              AND dsm.sponsor_org_id = :sponsor_org_id
              AND dsm.status = 'ACTIVE'
              AND u.role = 'DRIVER'
              AND u.status = 'ACTIVE'
            """
        ),
        {
            "driver_user_id": driver_user_id,
            "sponsor_org_id": sponsor_org_id,
        },
    ).mappings().first()

    if driver is None:
        return "Driver not found.", 404

    # Save the sponsor's identity so we can switch back later.
    session["original_sponsor_user_id"] = session["user_id"]
    session["original_sponsor_org_id"] = session["sponsor_org_id"]
    session["impersonating_driver"] = True

    # Temporarily make the session act like the selected driver.
    session["user_id"] = driver_user_id
    session["role"] = "DRIVER"

    return redirect(url_for("driver_dashboard"))

# 25150 - Stop Driver Impersonation and Return to Sponsor
@app.post("/sponsor/stop-impersonating")
def sponsor_stop_impersonating():
    if not session.get("impersonating_driver"):
        return redirect(url_for("login"))

    sponsor_user_id = session.get("original_sponsor_user_id")
    sponsor_org_id = session.get("original_sponsor_org_id")

    if not sponsor_user_id or not sponsor_org_id:
        session.clear()
        return redirect(url_for("login"))

    # Restore the original sponsor session.
    session["user_id"] = sponsor_user_id
    session["sponsor_org_id"] = sponsor_org_id
    session["role"] = "SPONSOR"

    # Remove the temporary impersonation information.
    session.pop("original_sponsor_user_id", None)
    session.pop("original_sponsor_org_id", None)
    session.pop("impersonating_driver", None)

    return redirect(url_for("sponsor_dashboard"))

# 25171 - Sponsor Management and Points - Point Management
@app.route("/sponsor/points", methods=["GET", "POST"])
@sponsor_required
def sponsor_points():
    message = None

    if request.method == "POST":
        driver_user_id = request.form.get("driver_user_id")
        action = request.form.get("action")
        reason = request.form.get("reason", "").strip()

        try:
            points = int(request.form.get("points", "0"))
        except ValueError:
            points = 0

        if points <= 0 or action not in ("add", "deduct") or not reason:
            message = "Please enter a valid point amount, action, and reason."
        else:
            try:
                # Make sure this driver actually belongs to this sponsor.
                driver = db.session.execute(
                    text(
                        """
                        SELECT point_balance
                        FROM driver_sponsor_membership
                        WHERE driver_user_id = :driver_user_id
                          AND sponsor_org_id = :sponsor_org_id
                          AND status = 'ACTIVE'
                        FOR UPDATE
                        """
                    ),
                    {
                        "driver_user_id": driver_user_id,
                        "sponsor_org_id": session["sponsor_org_id"],
                    },
                ).mappings().first()

                if driver is None:
                    message = "Driver not found."
                else:
                    point_change = points if action == "add" else -points
                    new_balance = driver["point_balance"] + point_change

                    if new_balance < 0:
                        message = "A driver's point balance cannot be negative."
                    else:
                        # Update the driver's current balance.
                        db.session.execute(
                            text(
                                """
                                UPDATE driver_sponsor_membership
                                SET point_balance = :new_balance
                                WHERE driver_user_id = :driver_user_id
                                  AND sponsor_org_id = :sponsor_org_id
                                """
                            ),
                            {
                                "new_balance": new_balance,
                                "driver_user_id": driver_user_id,
                                "sponsor_org_id": session["sponsor_org_id"],
                            },
                        )

                        # Record the change in the point ledger.
                        db.session.execute(
                            text(
                                """
                                INSERT INTO point_change
                                    (driver_user_id,
                                     sponsor_org_id,
                                     actor_user_id,
                                     points,
                                     reason)
                                VALUES
                                    (:driver_user_id,
                                     :sponsor_org_id,
                                     :actor_user_id,
                                     :points,
                                     :reason)
                                """
                            ),
                            {
                                "driver_user_id": driver_user_id,
                                "sponsor_org_id": session["sponsor_org_id"],
                                "actor_user_id": session["user_id"],
                                "points": point_change,
                                "reason": reason,
                            },
                        )

                        # Keep the selected-sponsor cache used by legacy
                        # driver pages synchronized when applicable.
                        db.session.execute(
                            text(
                                """
                                UPDATE driver_profile
                                SET point_balance = :new_balance
                                WHERE user_id = :driver_user_id
                                  AND sponsor_org_id = :sponsor_org_id
                                """
                            ),
                            {
                                "new_balance": new_balance,
                                "driver_user_id": driver_user_id,
                                "sponsor_org_id": session["sponsor_org_id"],
                            },
                        )

                        change_label = (
                            f"+{point_change}" if point_change > 0
                            else str(point_change)
                        )
                        create_driver_notification(
                            driver_user_id=driver_user_id,
                            sponsor_org_id=session["sponsor_org_id"],
                            notification_type="POINT_CHANGE",
                            title="Your points changed",
                            message=(
                                f"Your sponsor recorded a {change_label} point "
                                f"change for {reason}. Your new balance is "
                                f"{new_balance} points."
                            ),
                            preference="point",
                        )

                        db.session.commit()
                        message = "Point balance updated successfully."

            except Exception:
                db.session.rollback()
                app.logger.exception("Point management update failed")
                message = "Unable to update points. Please try again."

    drivers = db.session.execute(
        text(
            """
            SELECT u.user_id,
                   u.first_name,
                   u.last_name,
                   dsm.point_balance
            FROM app_user u
            JOIN driver_sponsor_membership dsm
              ON u.user_id = dsm.driver_user_id
            WHERE dsm.sponsor_org_id = :sponsor_org_id
              AND dsm.status = 'ACTIVE'
              AND u.role = 'DRIVER'
              AND u.status = 'ACTIVE'
            ORDER BY u.last_name, u.first_name
            """
        ),
        {
            "sponsor_org_id": session["sponsor_org_id"]
        },
    ).mappings().all()

    return render_template(
        "sponsor_points.html",
        drivers=drivers,
        message=message
    )


# 25176 - Sponsor Management and Points - Point Tracking
@app.get("/sponsor/point-history")
@sponsor_required
def sponsor_point_history():
    drivers = db.session.execute(
        text(
            """
            SELECT u.user_id,
                   u.first_name,
                   u.last_name,
                   dsm.point_balance
            FROM app_user u
            JOIN driver_sponsor_membership dsm
              ON u.user_id = dsm.driver_user_id
            WHERE dsm.sponsor_org_id = :sponsor_org_id
              AND dsm.status = 'ACTIVE'
              AND u.role = 'DRIVER'
            ORDER BY u.last_name, u.first_name
            """
        ),
        {
            "sponsor_org_id": session["sponsor_org_id"]
        },
    ).mappings().all()

    point_history = db.session.execute(
        text(
            """
            SELECT pc.point_change_id,
                   pc.driver_user_id,
                   pc.points,
                   pc.reason,
                   pc.created_at,
                   u.first_name,
                   u.last_name
            FROM point_change pc
            JOIN app_user u
              ON pc.driver_user_id = u.user_id
            WHERE pc.sponsor_org_id = :sponsor_org_id
            ORDER BY pc.created_at DESC
            """
        ),
        {
            "sponsor_org_id": session["sponsor_org_id"]
        },
    ).mappings().all()

    return render_template(
        "sponsor_point_history.html",
        drivers=drivers,
        point_history=point_history
    )


# 25175 - Sponsor Management and Points - Order Management
@app.get("/sponsor/orders")
@sponsor_required
def sponsor_orders():
    orders = db.session.execute(
        text(
            """
            SELECT po.order_id,
                   po.status,
                   po.total_points,
                   po.total_usd,
                   po.created_at,
                   u.first_name,
                   u.last_name
            FROM purchase_order po
            JOIN app_user u
              ON po.driver_user_id = u.user_id
            WHERE po.sponsor_org_id = :sponsor_org_id
            ORDER BY po.created_at DESC
            """
        ),
        {
            "sponsor_org_id": session["sponsor_org_id"]
        },
    ).mappings().all()

    return render_template(
        "sponsor_orders.html",
        orders=orders
    )


# 25156 - Sponsor Management and Points - Sponsor Communications
@app.get("/sponsor/communications")
@sponsor_required
def sponsor_communications():
    drivers = db.session.execute(
        text(
            """
            SELECT u.user_id,
                   u.first_name,
                   u.last_name,
                   u.email,
                   u.phone,
                   u.status
            FROM app_user u
            JOIN driver_sponsor_membership dsm
              ON u.user_id = dsm.driver_user_id
            WHERE dsm.sponsor_org_id = :sponsor_org_id
              AND dsm.status = 'ACTIVE'
              AND u.role = 'DRIVER'
            ORDER BY u.last_name, u.first_name
            """
        ),
        {
            "sponsor_org_id": session["sponsor_org_id"]
        },
    ).mappings().all()

    return render_template(
        "sponsor_communications.html",
        drivers=drivers
    )


# 21752 & 22364 - Driver sign in and safe login-failure feedback

@app.route("/driver/login", methods=["GET", "POST"])
def driver_login():
    message = None
    if request.args.get("password_reset") == "success":
        message = "Your password was reset successfully. You can now sign in."
    email = ""

    if request.method == "POST":
        session.clear()

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            message = "Please enter both an email and password."
            return render_template(
                "driver_login.html",
                message=message,
                email=email,
            )

        try:
            user = db.session.execute(
                text(
                    """
                    SELECT u.user_id, u.password_hash, u.status,
                           d.sponsor_org_id
                    FROM app_user AS u
                    JOIN driver_profile AS d
                      ON d.user_id = u.user_id
                    WHERE u.email = :email
                      AND u.role = 'DRIVER'
                    """
                ),
                {"email": email},
            ).mappings().first()
        except Exception:
            app.logger.exception("Driver login database error")
            db.session.rollback()
            message = "Unable to sign in right now. Please try again."
            return render_template(
                "driver_login.html",
                message=message,
                email=email,
            )

        credentials_are_valid = (
            user is not None
            and user["password_hash"] is not None
            and check_password_hash(user["password_hash"], password)
        )

        if credentials_are_valid and user["status"] != "ACTIVE":
            message = ACCOUNT_UNAVAILABLE_MESSAGE
        elif credentials_are_valid:
            session["user_id"] = user["user_id"]
            session["role"] = "DRIVER"
            session["sponsor_org_id"] = user["sponsor_org_id"]
            return redirect(url_for("driver_dashboard"))

        # Keep the response identical for unknown, inactive, non-driver, and
        # incorrect-password accounts so the page does not reveal membership.
        if not credentials_are_valid:
            message = "Invalid email or password."

    return render_template(
        "driver_login.html",
        message=message,
        email=email,
    )


@app.get("/driver/dashboard")
@driver_required
def driver_dashboard():
    try:
        memberships = db.session.execute(
            text(
                """
                SELECT dsm.sponsor_org_id,
                       dsm.point_balance,
                       so.name AS sponsor_name
                FROM driver_sponsor_membership AS dsm
                JOIN sponsor_org AS so
                  ON so.sponsor_org_id = dsm.sponsor_org_id
                WHERE dsm.driver_user_id = :driver_user_id
                  AND dsm.status = 'ACTIVE'
                  AND so.status = 'ACTIVE'
                ORDER BY so.name
                """
            ),
            {"driver_user_id": session["user_id"]},
        ).mappings().all()

        unread_notifications = db.session.execute(
            text(
                """
                SELECT COUNT(*)
                FROM driver_notification
                WHERE driver_user_id = :driver_user_id
                  AND read_at IS NULL
                """
            ),
            {"driver_user_id": session["user_id"]},
        ).scalar_one()
    except Exception:
        db.session.rollback()
        app.logger.exception("Driver dashboard database error")
        return "Unable to load the driver dashboard right now.", 500

    selected_sponsor_id = session.get("sponsor_org_id")
    selected_membership = next(
        (
            membership
            for membership in memberships
            if membership["sponsor_org_id"] == selected_sponsor_id
        ),
        None,
    )

    if selected_membership is None and memberships:
        selected_membership = memberships[0]
        selected_sponsor_id = selected_membership["sponsor_org_id"]
        session["sponsor_org_id"] = selected_sponsor_id
        sync_selected_driver_membership(
            session["user_id"], selected_sponsor_id
        )
        db.session.commit()

    return render_template(
        "driver_dashboard.html",
        memberships=memberships,
        selected_membership=selected_membership,
        unread_notifications=unread_notifications,
    )


@app.post("/driver/sponsors/<int:sponsor_org_id>/select")
@driver_required
def driver_select_sponsor(sponsor_org_id):
    """Change the driver's active sponsor context."""

    try:
        if not sync_selected_driver_membership(
            session["user_id"], sponsor_org_id
        ):
            db.session.rollback()
            return "Sponsor membership not found.", 404

        db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception("Driver sponsor selection failed")
        return "Unable to switch sponsors right now.", 500

    session["sponsor_org_id"] = sponsor_org_id
    flash("Sponsor program changed successfully.", "success")
    return redirect(url_for("driver_dashboard"))


@app.route("/driver/sponsors/request", methods=["GET", "POST"])
@driver_required
def driver_request_sponsorship():
    """Allow an active driver to request an additional sponsor."""

    message = None

    if request.method == "POST":
        try:
            sponsor_org_id = int(request.form.get("sponsor_org_id", ""))
        except ValueError:
            sponsor_org_id = 0

        if sponsor_org_id <= 0:
            message = "Select a sponsor organization."
        else:
            try:
                sponsor = db.session.execute(
                    text(
                        """
                        SELECT so.sponsor_org_id, so.name
                        FROM sponsor_org AS so
                        WHERE so.sponsor_org_id = :sponsor_org_id
                          AND so.status = 'ACTIVE'
                          AND NOT EXISTS (
                              SELECT 1
                              FROM driver_sponsor_membership AS dsm
                              WHERE dsm.driver_user_id = :driver_user_id
                                AND dsm.sponsor_org_id = so.sponsor_org_id
                                AND dsm.status = 'ACTIVE'
                          )
                          AND NOT EXISTS (
                              SELECT 1
                              FROM driver_application AS da
                              WHERE da.driver_user_id = :driver_user_id
                                AND da.sponsor_org_id = so.sponsor_org_id
                                AND da.status IN ('INCOMPLETE', 'PENDING')
                          )
                        """
                    ),
                    {
                        "sponsor_org_id": sponsor_org_id,
                        "driver_user_id": session["user_id"],
                    },
                ).mappings().first()

                if sponsor is None:
                    message = (
                        "That sponsor is unavailable or already associated "
                        "with your account."
                    )
                else:
                    db.session.execute(
                        text(
                            """
                            INSERT INTO driver_application
                                (driver_user_id, sponsor_org_id, status, reason)
                            VALUES
                                (:driver_user_id, :sponsor_org_id, 'PENDING',
                                 :reason)
                            """
                        ),
                        {
                            "driver_user_id": session["user_id"],
                            "sponsor_org_id": sponsor_org_id,
                            "reason": "Additional sponsor membership request",
                        },
                    )
                    db.session.commit()
                    flash(
                        f"Your request to join {sponsor['name']} was submitted.",
                        "success",
                    )
                    return redirect(url_for("driver_request_sponsorship"))
            except Exception:
                db.session.rollback()
                app.logger.exception("Additional sponsorship request failed")
                message = "Unable to submit the sponsorship request right now."

    available_sponsors = db.session.execute(
        text(
            """
            SELECT so.sponsor_org_id, so.name
            FROM sponsor_org AS so
            WHERE so.status = 'ACTIVE'
              AND NOT EXISTS (
                  SELECT 1
                  FROM driver_sponsor_membership AS dsm
                  WHERE dsm.driver_user_id = :driver_user_id
                    AND dsm.sponsor_org_id = so.sponsor_org_id
                    AND dsm.status = 'ACTIVE'
              )
              AND NOT EXISTS (
                  SELECT 1
                  FROM driver_application AS da
                  WHERE da.driver_user_id = :driver_user_id
                    AND da.sponsor_org_id = so.sponsor_org_id
                    AND da.status IN ('INCOMPLETE', 'PENDING')
              )
            ORDER BY so.name
            """
        ),
        {"driver_user_id": session["user_id"]},
    ).mappings().all()

    pending_applications = db.session.execute(
        text(
            """
            SELECT so.name AS sponsor_name, da.status, da.created_at
            FROM driver_application AS da
            JOIN sponsor_org AS so
              ON so.sponsor_org_id = da.sponsor_org_id
            WHERE da.driver_user_id = :driver_user_id
              AND da.status IN ('INCOMPLETE', 'PENDING')
            ORDER BY da.created_at DESC
            """
        ),
        {"driver_user_id": session["user_id"]},
    ).mappings().all()

    return render_template(
        "driver_sponsorship_request.html",
        available_sponsors=available_sponsors,
        pending_applications=pending_applications,
        message=message,
    )


@app.route("/driver/notifications", methods=["GET", "POST"])
@driver_required
def driver_notifications():
    """Show driver alerts and manage optional alert preferences."""

    if request.method == "POST":
        point_alerts_enabled = request.form.get("point_alerts_enabled") == "on"
        order_alerts_enabled = request.form.get("order_alerts_enabled") == "on"

        try:
            db.session.execute(
                text(
                    """
                    UPDATE driver_profile
                    SET point_alerts_enabled = :point_alerts_enabled,
                        order_alerts_enabled = :order_alerts_enabled
                    WHERE user_id = :driver_user_id
                    """
                ),
                {
                    "point_alerts_enabled": point_alerts_enabled,
                    "order_alerts_enabled": order_alerts_enabled,
                    "driver_user_id": session["user_id"],
                },
            )
            db.session.commit()
            flash("Alert preferences updated successfully.", "success")
        except Exception:
            db.session.rollback()
            app.logger.exception("Driver alert preference update failed")
            return "Unable to update alert preferences right now.", 500

        return redirect(url_for("driver_notifications"))

    preferences = db.session.execute(
        text(
            """
            SELECT point_alerts_enabled, order_alerts_enabled
            FROM driver_profile
            WHERE user_id = :driver_user_id
            """
        ),
        {"driver_user_id": session["user_id"]},
    ).mappings().first()

    notifications = db.session.execute(
        text(
            """
            SELECT dn.notification_id, dn.notification_type,
                   dn.title, dn.message, dn.created_at, dn.read_at,
                   so.name AS sponsor_name
            FROM driver_notification AS dn
            LEFT JOIN sponsor_org AS so
              ON so.sponsor_org_id = dn.sponsor_org_id
            WHERE dn.driver_user_id = :driver_user_id
            ORDER BY dn.created_at DESC, dn.notification_id DESC
            """
        ),
        {"driver_user_id": session["user_id"]},
    ).mappings().all()

    db.session.execute(
        text(
            """
            UPDATE driver_notification
            SET read_at = CURRENT_TIMESTAMP
            WHERE driver_user_id = :driver_user_id
              AND read_at IS NULL
            """
        ),
        {"driver_user_id": session["user_id"]},
    )
    db.session.commit()

    return render_template(
        "driver_notifications.html",
        preferences=preferences,
        notifications=notifications,
    )


# 22362 & 22363 - Change password and explain complexity requirements

@app.route("/driver/password/change", methods=["GET", "POST"])
@driver_required
def driver_change_password():
    message = None
    password_errors = []

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        try:
            user = db.session.execute(
                text(
                    """
                    SELECT password_hash
                    FROM app_user
                    WHERE user_id = :user_id
                      AND role = 'DRIVER'
                    """
                ),
                {"user_id": session["user_id"]},
            ).mappings().first()
        except Exception:
            db.session.rollback()
            app.logger.exception("Driver password lookup failed")
            return "Unable to change your password right now.", 500

        if not current_password or not new_password or not confirm_password:
            message = "Complete all password fields."
        elif (
            user is None
            or not user["password_hash"]
            or not check_password_hash(
                user["password_hash"], current_password
            )
        ):
            message = "Current password is incorrect."
        elif new_password != confirm_password:
            message = "New passwords do not match."
        else:
            password_errors = get_password_validation_errors(new_password)
            if password_errors:
                message = format_password_validation_errors(password_errors)
            elif check_password_hash(user["password_hash"], new_password):
                message = "Choose a password different from your current password."
            else:
                try:
                    update_result = db.session.execute(
                        text(
                            """
                            UPDATE app_user
                            SET password_hash = :new_password_hash
                            WHERE user_id = :user_id
                              AND role = 'DRIVER'
                              AND password_hash = :current_password_hash
                            """
                        ),
                        {
                            "new_password_hash": generate_password_hash(
                                new_password
                            ),
                            "user_id": session["user_id"],
                            "current_password_hash": user["password_hash"],
                        },
                    )
                    if update_result.rowcount != 1:
                        raise RuntimeError("Driver password was not updated")

                    db.session.execute(
                        text(
                            """
                            INSERT INTO audit_log
                                (category, actor_user_id, target_user_id,
                                 success, reason)
                            VALUES
                                ('PASSWORD_CHANGE', :user_id, :user_id,
                                 TRUE, :reason)
                            """
                        ),
                        {
                            "user_id": session["user_id"],
                            "reason": "Driver changed password",
                        },
                    )
                    db.session.commit()
                except Exception:
                    db.session.rollback()
                    app.logger.exception("Driver password change failed")
                    message = (
                        "Unable to change your password right now. "
                        "Please try again."
                    )
                else:
                    flash("Password changed successfully.", "success")
                    return redirect(url_for("driver_profile"))

    return render_template(
        "driver_change_password.html",
        message=message,
        password_errors=password_errors,
        password_requirements=get_password_requirements(),
    )


# 22580, 23861, 23864, 23866 & 23868 - Driver point history

@app.get("/driver/point-history")
@driver_required
def driver_point_history():
    try:
        point_history = db.session.execute(
            text(
                """
                SELECT pc.point_change_id,
                       pc.points,
                       pc.reason,
                       pc.created_at,
                       s.name AS sponsor_name,
                       dsm.point_balance - COALESCE(SUM(pc.points) OVER (
                           PARTITION BY pc.sponsor_org_id
                           ORDER BY pc.created_at DESC, pc.point_change_id DESC
                           ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
                       ), 0) AS resulting_balance
                FROM point_change AS pc
                JOIN sponsor_org AS s
                  ON s.sponsor_org_id = pc.sponsor_org_id
                JOIN driver_sponsor_membership AS dsm
                  ON dsm.driver_user_id = pc.driver_user_id
                 AND dsm.sponsor_org_id = pc.sponsor_org_id
                WHERE pc.driver_user_id = :driver_user_id
                ORDER BY pc.created_at DESC, pc.point_change_id DESC
                """
            ),
            {"driver_user_id": session["user_id"]},
        ).mappings().all()
    except Exception:
        db.session.rollback()
        app.logger.exception("Driver point history database error")
        return "Unable to load point history right now.", 500

    return render_template(
        "driver_point_history.html",
        point_history=point_history,
    )

#24950 - filter and seach purchase history

ORDER_STATUSES = ("PLACED", "CANCELLED", "SHIPPED", "DELIVERED")


def get_order_history_filters() -> dict:
    """Validate optional purchase-history filters from the query string."""

    status = request.args.get("status", "").strip().upper()
    keyword = request.args.get("q", "").strip()

    if status and status not in ORDER_STATUSES:
        raise ValueError("Unsupported order status.")
    if len(keyword) > 100:
        raise ValueError("Search must be 100 characters or fewer.")

    dates = {}
    for name in ("from", "to"):
        raw_value = request.args.get(name, "").strip()
        if raw_value:
            try:
                dates[name] = datetime.strptime(raw_value, "%Y-%m-%d").date()
            except ValueError:
                raise ValueError(
                    f"'{name}' must be a date in YYYY-MM-DD format."
                )

    date_from = dates.get("from")
    date_to = dates.get("to")
    if date_from and date_to and date_from > date_to:
        raise ValueError("The start date must not be after the end date.")

    return {
        "status": status,
        "keyword": keyword,
        "date_from": date_from,
        "date_to": date_to,
    }


def build_order_history_query(driver_user_id: int, filters: dict):
    """Build the driver-scoped history query with bound parameters only."""

    sql = """
        SELECT po.order_id, po.status, po.total_points, po.total_usd,
               po.created_at, s.name AS sponsor_name
        FROM purchase_order AS po
        JOIN sponsor_org AS s
            ON s.sponsor_org_id = po.sponsor_org_id
        WHERE po.driver_user_id = :driver_user_id
    """
    params = {"driver_user_id": driver_user_id}

    if filters["status"]:
        sql += " AND po.status = :status"
        params["status"] = filters["status"]

    keyword = filters["keyword"]
    if keyword:
        escaped = (
            keyword.replace("!", "!!").replace("%", "!%").replace("_", "!_")
        )
        params["keyword"] = f"%{escaped}%"
        line_match = """EXISTS (
            SELECT 1 FROM order_line AS ol
            WHERE ol.order_id = po.order_id
              AND LOWER(ol.title) LIKE LOWER(:keyword) ESCAPE '!'
        )"""
        number = keyword.lstrip("#")
        if number.isascii() and number.isdigit() and len(number) <= 18:
            params["order_id"] = int(number)
            sql += f" AND (po.order_id = :order_id OR {line_match})"
        else:
            sql += f" AND {line_match}"

    if filters["date_from"]:
        sql += " AND po.created_at >= :date_from"
        params["date_from"] = filters["date_from"].isoformat()

    if filters["date_to"]:
        sql += " AND po.created_at < :date_to_end"
        params["date_to_end"] = (
            filters["date_to"] + timedelta(days=1)
        ).isoformat()

    sql += " ORDER BY po.created_at DESC, po.order_id DESC"
    return sql, params

# 23886, 23887, 23888, 23890 & 23892 - Driver purchase self-service

@app.get("/driver/orders")
@driver_required
def driver_orders():
    """Show the authenticated driver's filtered purchase history."""

    try:
        filters = get_order_history_filters()
    except ValueError as exc:
        return str(exc), 400

    sql, params = build_order_history_query(session["user_id"], filters)

    try:
        orders = db.session.execute(text(sql), params).mappings().all()
    except Exception:
        db.session.rollback()
        app.logger.exception("Driver purchase history database error")
        return "Unable to load purchase history right now.", 500

    return render_template(
        "driver_orders.html",
        orders=orders,
        filters=filters,
        is_filtered=any(filters.values()),
    )


@app.get("/driver/orders/<int:order_id>")
@driver_required
def driver_order_detail(order_id):
    """Show one purchase and its line items when it belongs to the driver."""

    parameters = {
        "order_id": order_id,
        "driver_user_id": session["user_id"],
    }

    try:
        order = db.session.execute(
            text(
                """
                SELECT po.order_id,
                       po.status,
                       po.total_points,
                       po.total_usd,
                       COALESCE(po.shipping_address, dp.shipping_address)
                           AS shipping_address,
                       po.delivery_instructions,
                       po.created_at,
                       s.name AS sponsor_name
                FROM purchase_order AS po
                JOIN sponsor_org AS s
                  ON s.sponsor_org_id = po.sponsor_org_id
                JOIN driver_profile AS dp
                  ON dp.user_id = po.driver_user_id
                WHERE po.order_id = :order_id
                  AND po.driver_user_id = :driver_user_id
                """
            ),
            parameters,
        ).mappings().first()

        if order is None:
            return "Order not found.", 404

        order_lines = db.session.execute(
            text(
                """
                SELECT ol.order_line_id,
                       ol.external_product_id,
                       ol.title,
                       ol.quantity,
                       ol.unit_price_usd,
                       ol.unit_points
                FROM order_line AS ol
                JOIN purchase_order AS po
                  ON po.order_id = ol.order_id
                WHERE ol.order_id = :order_id
                  AND po.driver_user_id = :driver_user_id
                ORDER BY ol.order_line_id ASC
                """
            ),
            parameters,
        ).mappings().all()
    except Exception:
        db.session.rollback()
        app.logger.exception("Driver purchase detail database error")
        return "Unable to load purchase details right now.", 500

    return render_template(
        "driver_order_detail.html",
        order=order,
        order_lines=order_lines,
    )


@app.post("/driver/orders/<int:order_id>/update")
@driver_required
def driver_update_order(order_id):
    """Update fulfillment details for an owned order still in PLACED status."""

    if not valid_csrf_token():
        return "Invalid form token.", 400

    shipping_address = request.form.get("shipping_address", "").strip()
    delivery_instructions = request.form.get(
        "delivery_instructions", ""
    ).strip()

    if not shipping_address:
        flash("A shipping address is required.", "error")
        return redirect(url_for("driver_order_detail", order_id=order_id))
    if len(shipping_address) > 400:
        flash("The shipping address must be 400 characters or fewer.", "error")
        return redirect(url_for("driver_order_detail", order_id=order_id))
    if len(delivery_instructions) > 500:
        flash(
            "Delivery instructions must be 500 characters or fewer.",
            "error",
        )
        return redirect(url_for("driver_order_detail", order_id=order_id))

    parameters = {
        "order_id": order_id,
        "driver_user_id": session["user_id"],
        "shipping_address": shipping_address,
        "delivery_instructions": delivery_instructions or None,
    }

    try:
        order = db.session.execute(
            text(
                """
                SELECT order_id, status, sponsor_org_id,
                       shipping_address, delivery_instructions
                FROM purchase_order
                WHERE order_id = :order_id
                  AND driver_user_id = :driver_user_id
                FOR UPDATE
                """
            ),
            parameters,
        ).mappings().first()

        if order is None:
            db.session.rollback()
            return "Order not found.", 404

        if order["status"] != "PLACED":
            db.session.rollback()
            flash(
                "This order can no longer be updated because fulfillment "
                "has already started.",
                "error",
            )
            return redirect(
                url_for("driver_order_detail", order_id=order_id)
            )

        update_result = db.session.execute(
            text(
                """
                UPDATE purchase_order
                SET shipping_address = :shipping_address,
                    delivery_instructions = :delivery_instructions
                WHERE order_id = :order_id
                  AND driver_user_id = :driver_user_id
                  AND status = 'PLACED'
                """
            ),
            parameters,
        )
        if update_result.rowcount != 1:
            raise RuntimeError("Eligible order was not updated")

        changed_fields = []
        if order["shipping_address"] != shipping_address:
            changed_fields.append("shipping_address")
        if (order["delivery_instructions"] or "") != delivery_instructions:
            changed_fields.append("delivery_instructions")

        write_audit_log(
            category="ORDER",
            actor_user_id=get_audit_actor_id(),
            target_user_id=session["user_id"],
            sponsor_org_id=order["sponsor_org_id"],
            success=True,
            reason=f"Driver updated order #{order_id}",
            detail={
                "action": "ORDER_FULFILLMENT_DETAILS_UPDATED",
                "order_id": order_id,
                "changed_fields": changed_fields,
            },
        )
        db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception("Driver order update failed")
        return "Unable to update this order right now.", 500

    flash(f"Order #{order_id} was updated successfully.", "success")
    return redirect(url_for("driver_order_detail", order_id=order_id))


@app.post("/driver/orders/<int:order_id>/cancel")
@driver_required
def driver_cancel_order(order_id):
    """Cancel an owned order only while it is still in PLACED status."""

    parameters = {
        "order_id": order_id,
        "driver_user_id": session["user_id"],
    }

    try:
        order = db.session.execute(
            text(
                """
                SELECT po.order_id, po.status, po.total_points,
                       po.sponsor_org_id, dsm.point_balance
                FROM purchase_order AS po
                JOIN driver_sponsor_membership AS dsm
                  ON dsm.driver_user_id = po.driver_user_id
                 AND dsm.sponsor_org_id = po.sponsor_org_id
                WHERE po.order_id = :order_id
                  AND po.driver_user_id = :driver_user_id
                FOR UPDATE
                """
            ),
            parameters,
        ).mappings().first()

        if order is None:
            db.session.rollback()
            return "Order not found.", 404

        if order["status"] != "PLACED":
            db.session.rollback()
            flash(
                "This order can no longer be canceled because it is not in "
                "Placed status.",
                "error",
            )
            return redirect(
                url_for("driver_order_detail", order_id=order_id)
            )

        update_result = db.session.execute(
            text(
                """
                UPDATE purchase_order
                SET status = 'CANCELLED'
                WHERE order_id = :order_id
                  AND driver_user_id = :driver_user_id
                  AND status = 'PLACED'
                """
            ),
            parameters,
        )

        if update_result.rowcount != 1:
            db.session.rollback()
            flash(
                "The order could not be canceled because its status changed. "
                "Please review the current order status.",
                "error",
            )
            return redirect(
                url_for("driver_order_detail", order_id=order_id)
            )

        refund_parameters = {
            **parameters,
            "points": order["total_points"],
            "sponsor_org_id": order["sponsor_org_id"],
            "reason": f"Refund for canceled order #{order_id}",
        }
        refund_result = db.session.execute(
            text(
                """
                UPDATE driver_sponsor_membership
                SET point_balance = point_balance + :points
                WHERE driver_user_id = :driver_user_id
                  AND sponsor_org_id = :sponsor_org_id
                  AND status = 'ACTIVE'
                """
            ),
            refund_parameters,
        )
        if refund_result.rowcount != 1:
            raise RuntimeError("Driver balance was not updated")

        db.session.execute(
            text(
                """
                UPDATE driver_profile
                SET point_balance = point_balance + :points
                WHERE user_id = :driver_user_id
                  AND sponsor_org_id = :sponsor_org_id
                """
            ),
            refund_parameters,
        )

        db.session.execute(
            text(
                """
                INSERT INTO point_change
                    (driver_user_id, sponsor_org_id, actor_user_id,
                     points, reason)
                VALUES
                    (:driver_user_id, :sponsor_org_id, :driver_user_id,
                     :points, :reason)
                """
            ),
            refund_parameters,
        )

        new_balance = order["point_balance"] + order["total_points"]
        create_driver_notification(
            driver_user_id=session["user_id"],
            sponsor_org_id=order["sponsor_org_id"],
            notification_type="POINT_CHANGE",
            title="Your points changed",
            message=(
                f"+{order['total_points']} points were refunded after "
                f"order #{order_id} was canceled. Your new balance is "
                f"{new_balance} points."
            ),
            preference="point",
        )

        db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception("Driver order cancellation failed")
        return "Unable to cancel this order right now.", 500

    flash(f"Order #{order_id} was canceled successfully.", "success")
    return redirect(url_for("driver_order_detail", order_id=order_id))


# 22367 & 22368 - View and update the authenticated driver's profile

@app.route("/driver/profile", methods=["GET", "POST"])
@driver_required
def driver_profile():
    message = None

    if request.method == "POST":
        first_name = request.form.get("first_name", "").strip()
        last_name = request.form.get("last_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        shipping_address = request.form.get("shipping_address", "").strip()

        if not first_name or not last_name or not email:
            message = "First name, last name, and email are required."
        elif "@" not in email:
            message = "Please enter a valid email address."
        elif (
            len(first_name) > 80
            or len(last_name) > 80
            or len(email) > 255
            or len(phone) > 40
            or len(shipping_address) > 400
        ):
            message = "One or more profile fields are too long."
        else:
            try:
                db.session.execute(
                    text(
                        """
                        UPDATE app_user
                        SET first_name = :first_name,
                            last_name = :last_name,
                            email = :email,
                            phone = :phone
                        WHERE user_id = :user_id
                          AND role = 'DRIVER'
                        """
                    ),
                    {
                        "first_name": first_name,
                        "last_name": last_name,
                        "email": email,
                        "phone": phone if phone else None,
                        "user_id": session["user_id"],
                    },
                )
                db.session.execute(
                    text(
                        """
                        UPDATE driver_profile
                        SET shipping_address = :shipping_address
                        WHERE user_id = :user_id
                        """
                    ),
                    {
                        "shipping_address": (
                            shipping_address if shipping_address else None
                        ),
                        "user_id": session["user_id"],
                    },
                )
                db.session.commit()
                message = "Profile updated successfully."
            except Exception:
                db.session.rollback()
                app.logger.exception("Driver profile update failed")
                message = "Unable to update profile. Please try again."

    try:
        user = db.session.execute(
            text(
                """
                SELECT u.user_id, u.email, u.first_name, u.last_name,
                       u.phone, u.status, d.shipping_address,
                       d.sponsor_org_id AS selected_sponsor_org_id
                FROM app_user AS u
                JOIN driver_profile AS d
                  ON d.user_id = u.user_id
                WHERE u.user_id = :user_id
                  AND u.role = 'DRIVER'
                """
            ),
            {"user_id": session["user_id"]},
        ).mappings().first()
    except Exception:
        app.logger.exception("Driver profile database error")
        db.session.rollback()
        return "Unable to load profile.", 500

    if user is None:
        session.clear()
        return redirect(url_for("driver_login"))

    memberships = []
    if "selected_sponsor_org_id" in user:
        try:
            memberships = db.session.execute(
                text(
                    """
                    SELECT dsm.sponsor_org_id, dsm.status,
                           dsm.point_balance, dsm.joined_at,
                           so.name AS sponsor_name
                    FROM driver_sponsor_membership AS dsm
                    JOIN sponsor_org AS so
                      ON so.sponsor_org_id = dsm.sponsor_org_id
                    WHERE dsm.driver_user_id = :user_id
                    ORDER BY dsm.status = 'ACTIVE' DESC, so.name
                    """
                ),
                {"user_id": session["user_id"]},
            ).mappings().all()
        except Exception:
            app.logger.exception("Driver memberships database error")
            db.session.rollback()
            return "Unable to load sponsor memberships.", 500
    elif "sponsor_name" in user:
        # Compatibility representation for existing route-level tests.
        memberships = [{
            "sponsor_org_id": user.get("sponsor_org_id"),
            "status": "ACTIVE",
            "point_balance": user.get("point_balance", 0),
            "sponsor_name": user["sponsor_name"],
        }]

    return render_template(
        "driver_profile.html",
        user=user,
        memberships=memberships,
        message=message,
    )


# 22358 - Sign out of a driver account

@app.route("/driver/logout", methods=["GET", "POST"])
def driver_logout():
    if session.get("impersonator_admin_id") is not None:
        return redirect(url_for("driver_dashboard"))

    session.clear()
    return redirect(url_for("driver_login"))


# Catalog browsing, sponsor isolation, secured catalog API

def get_positive_int(
    raw_value: str | None,
    default: int,
    maximum: int,
) -> int | None:
    """Return a bounded positive integer, or None for invalid input."""

    if raw_value is None or raw_value == "":
        return default

    try:
        value = int(raw_value)
    except ValueError:
        return None

    if value < 1 or value > maximum:
        return None

    return value

CATALOG_SORT_ORDERS = {
    "default": "ci.catalog_item_id ASC",
    "name_asc": "ci.title ASC, ci.catalog_item_id ASC",
    "name_desc": "ci.title DESC, ci.catalog_item_id ASC",
    "points_asc": "points_price ASC, ci.catalog_item_id ASC",
    "points_desc": "points_price DESC, ci.catalog_item_id ASC",
}

CATALOG_POINTS_MAX = 2_147_483_647


def validate_catalog_points_range(min_points, max_points):
    """Validate optional inclusive integer bounds."""

    for name, value in (
        ("minPoints", min_points),
        ("maxPoints", max_points),
    ):
        if value is not None and (
            type(value) is not int
            or value < 0
            or value > CATALOG_POINTS_MAX
        ):
            raise ValueError(
                f"{name} must be a whole number between "
                f"0 and {CATALOG_POINTS_MAX}."
            )

    if (
        min_points is not None
        and max_points is not None
        and min_points > max_points
    ):
        raise ValueError("minPoints must not exceed maxPoints.")


def get_optional_catalog_points(name: str) -> int | None:
    """Parse a blank/missing bound as unrestricted."""

    raw_value = request.args.get(name, "").strip()
    if not raw_value:
        return None

    if (
        len(raw_value) > 10
        or not raw_value.isascii()
        or not raw_value.isdigit()
    ):
        raise ValueError(
            f"{name} must be a whole number between "
            f"0 and {CATALOG_POINTS_MAX}."
        )

    value = int(raw_value)
    if value > CATALOG_POINTS_MAX:
        raise ValueError(
            f"{name} must be a whole number between "
            f"0 and {CATALOG_POINTS_MAX}."
        )

    return value

def get_driver_catalog_page(
    driver_user_id: int,
    page: int,
    page_size: int,
    *,
    query: str = "",
    category: str = "",
    sort: str = "default",
    min_points: int | None = None,
    max_points: int | None = None,
) -> tuple[list[dict], int]:
    """Load a filtered page of the driver's own active sponsor catalog."""

    validate_catalog_points_range(min_points, max_points)

    query = query.strip()
    category = category.strip()

    if len(query) > 100:
        raise ValueError("Search query must be 100 characters or fewer.")

    if len(category) > 120:
        raise ValueError("Category must be 120 characters or fewer.")

    if sort not in CATALOG_SORT_ORDERS:
        raise ValueError("Unsupported catalog sort option.")

    scope_sql = """
        FROM app_user AS u
        JOIN driver_profile AS dp
            ON dp.user_id = u.user_id
        JOIN sponsor_org AS so
            ON so.sponsor_org_id = dp.sponsor_org_id
        JOIN catalog_item AS ci
            ON ci.sponsor_org_id = dp.sponsor_org_id
        WHERE u.user_id = :driver_user_id
          AND u.role = 'DRIVER'
          AND u.status = 'ACTIVE'
          AND so.status = 'ACTIVE'
          AND ci.active = 1
    """

    filters = {"driver_user_id": driver_user_id}

    if query:
        escaped_query = (
            query.replace("!", "!!")
            .replace("%", "!%")
            .replace("_", "!_")
        )
        filters["keyword"] = f"%{escaped_query}%"

        scope_sql += """
          AND (
              LOWER(ci.title) LIKE LOWER(:keyword) ESCAPE '!'
              OR LOWER(COALESCE(ci.description, ''))
                  LIKE LOWER(:keyword) ESCAPE '!'
          )
        """

    if category:
        filters["category"] = category
        scope_sql += """
          AND ci.category = :category
        """

    if min_points is not None:
        filters["min_points"] = min_points
        scope_sql += """
          AND CEILING(ci.price_usd / so.point_dollar_value)
              >= :min_points
        """

    if max_points is not None:
        filters["max_points"] = max_points
        scope_sql += """
          AND CEILING(ci.price_usd / so.point_dollar_value)
              <= :max_points
        """

    total_items = db.session.execute(
        text("SELECT COUNT(*) " + scope_sql),
        filters,
    ).scalar_one()

    order_sql = CATALOG_SORT_ORDERS[sort]

    catalog_items = db.session.execute(
        text(
            """
            SELECT
                ci.catalog_item_id,
                ci.external_product_id,
                ci.title,
                ci.description,
                ci.category,
                ci.price_usd,
                ci.image_url,
                so.name AS sponsor_name,
                CEILING(
                    ci.price_usd / so.point_dollar_value
                ) AS points_price
            """
            + scope_sql
            + f"""
            ORDER BY {order_sql}
            LIMIT :page_size OFFSET :offset
            """
        ),
        {
            **filters,
            "page_size": page_size,
            "offset": (page - 1) * page_size,
        },
    ).mappings().all()

    return [dict(item) for item in catalog_items], total_items

def get_catalog_request_options() -> dict:
    """Validate catalog query parameters shared by HTML and JSON routes."""

    page = get_positive_int(
        request.args.get("page"),
        default=1,
        maximum=1_000_000,
    )
    page_size = get_positive_int(
        request.args.get("pageSize"),
        default=12,
        maximum=50,
    )

    if page is None or page_size is None:
        raise ValueError("page and pageSize must be positive integers.")

    query = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    sort = request.args.get("sort", "default").strip()

    if len(query) > 100:
        raise ValueError("Search query must be 100 characters or fewer.")
    if len(category) > 120:
        raise ValueError("Category must be 120 characters or fewer.")
    if sort not in CATALOG_SORT_ORDERS:
        raise ValueError("Unsupported catalog sort option.")

    min_points = get_optional_catalog_points("minPoints")
    max_points = get_optional_catalog_points("maxPoints")
    validate_catalog_points_range(min_points, max_points)

    return {
        "page": page,
        "page_size": page_size,
        "query": query,
        "category": category,
        "sort": sort,
        "min_points": min_points,
        "max_points": max_points,
    }


def get_driver_catalog_categories(driver_user_id: int) -> list[str]:
    """List categories only from the driver's own active sponsor catalog."""

    categories = db.session.execute(
        text(
            """
            SELECT DISTINCT ci.category
            FROM app_user AS u
            JOIN driver_profile AS dp
                ON dp.user_id = u.user_id
            JOIN sponsor_org AS so
                ON so.sponsor_org_id = dp.sponsor_org_id
            JOIN catalog_item AS ci
                ON ci.sponsor_org_id = dp.sponsor_org_id
            WHERE u.user_id = :driver_user_id
              AND u.role = 'DRIVER'
              AND u.status = 'ACTIVE'
              AND so.status = 'ACTIVE'
              AND ci.active = 1
              AND ci.category IS NOT NULL
              AND TRIM(ci.category) <> ''
            ORDER BY ci.category ASC
            """
        ),
        {"driver_user_id": driver_user_id},
    ).scalars().all()

    return list(categories)


@app.get("/driver/catalog")
@driver_required
def driver_catalog():
    """Render the driver's filtered, sorted sponsor catalog."""

    try:
        options = get_catalog_request_options()
    except ValueError as exc:
        return str(exc), 400

    try:
        catalog_items, total_items = get_driver_catalog_page(
            driver_user_id=session["user_id"],
            **options,
        )

        total_pages = max(
            1,
            (total_items + options["page_size"] - 1)
            // options["page_size"],
        )

        if options["page"] > total_pages:
            return redirect(
                url_for(
                    "driver_catalog",
                    page=total_pages,
                    pageSize=options["page_size"],
                    q=options["query"],
                    category=options["category"],
                    sort=options["sort"],
                    minPoints=options["min_points"],
                    maxPoints=options["max_points"],
                )
            )

        categories = get_driver_catalog_categories(session["user_id"])

    except Exception:
        db.session.rollback()
        app.logger.exception("Driver catalog database error")
        return "Unable to load catalog right now.", 500

    return render_template(
        "driver_catalog.html",
        catalog_items=catalog_items,
        total_items=total_items,
        total_pages=total_pages,
        page=options["page"],
        page_size=options["page_size"],
        query=options["query"],
        selected_category=options["category"],
        selected_sort=options["sort"],
        categories=categories,
        min_points=options["min_points"],
        max_points=options["max_points"],
    )

@app.get("/driver/catalog/<int:catalog_item_id>")
@driver_required
def driver_catalog_item_detail(catalog_item_id):
    """Show one active product from the driver's own sponsor catalog."""

    try:
        item = db.session.execute(
            text(
                """
                SELECT
                    ci.catalog_item_id,
                    ci.title,
                    ci.description,
                    ci.category,
                    ci.price_usd,
                    ci.image_url,
                    so.name AS sponsor_name,
                    dp.point_balance,
                    CEILING(
                        ci.price_usd / so.point_dollar_value
                    ) AS points_price
                FROM app_user AS u
                JOIN driver_profile AS dp
                    ON dp.user_id = u.user_id
                JOIN sponsor_org AS so
                    ON so.sponsor_org_id = dp.sponsor_org_id
                JOIN catalog_item AS ci
                    ON ci.sponsor_org_id = dp.sponsor_org_id
                WHERE u.user_id = :driver_user_id
                  AND u.role = 'DRIVER'
                  AND u.status = 'ACTIVE'
                  AND so.status = 'ACTIVE'
                  AND ci.active = 1
                  AND ci.catalog_item_id = :catalog_item_id
                """
            ),
            {
                "driver_user_id": session["user_id"],
                "catalog_item_id": catalog_item_id,
            },
        ).mappings().first()
    except Exception:
        db.session.rollback()
        app.logger.exception("Driver product detail database error")
        return "Unable to load product details right now.", 500

    if item is None:
        return "Catalog item not found.", 404

    points_price = int(item["points_price"])
    point_balance = int(item["point_balance"])

    return render_template(
        "driver_catalog_item_detail.html",
        item=item,
        points_price=points_price,
        point_balance=point_balance,
        can_afford=point_balance >= points_price,
        points_shortfall=max(0, points_price - point_balance),
    )

@app.post("/driver/catalog/<int:catalog_item_id>/purchase")
@driver_required
def driver_purchase_catalog_item(catalog_item_id):
    """Purchase one active item from the authenticated driver's catalog."""

    lookup_parameters = {
        "catalog_item_id": catalog_item_id,
        "driver_user_id": session["user_id"],
    }

    try:
        item = db.session.execute(
            text(
                """
                SELECT ci.catalog_item_id,
                       ci.external_product_id,
                       ci.title,
                       ci.price_usd,
                       dsm.sponsor_org_id,
                       dsm.point_balance,
                       so.name AS sponsor_name,
                       dp.shipping_address,
                       CEILING(
                           ci.price_usd / so.point_dollar_value
                       ) AS points_price
                FROM driver_profile AS dp
                JOIN driver_sponsor_membership AS dsm
                  ON dsm.driver_user_id = dp.user_id
                 AND dsm.sponsor_org_id = dp.sponsor_org_id
                JOIN sponsor_org AS so
                  ON so.sponsor_org_id = dsm.sponsor_org_id
                JOIN catalog_item AS ci
                  ON ci.sponsor_org_id = dsm.sponsor_org_id
                WHERE dp.user_id = :driver_user_id
                  AND ci.catalog_item_id = :catalog_item_id
                  AND dsm.status = 'ACTIVE'
                  AND so.status = 'ACTIVE'
                  AND ci.active = 1
                FOR UPDATE
                """
            ),
            lookup_parameters,
        ).mappings().first()

        if item is None:
            db.session.rollback()
            return "Catalog item not found.", 404

        points_price = int(item["points_price"])
        if item["point_balance"] < points_price:
            db.session.rollback()
            flash(
                f"You need {points_price} points to purchase "
                f"{item['title']}, but your balance is "
                f"{item['point_balance']} points.",
                "error",
            )
            return redirect(url_for("driver_catalog"))

        purchase_parameters = {
            "driver_user_id": session["user_id"],
            "actor_user_id": get_audit_actor_id(),
            "sponsor_org_id": item["sponsor_org_id"],
            "catalog_item_id": item["catalog_item_id"],
            "external_product_id": item["external_product_id"],
            "title": item["title"],
            "price_usd": item["price_usd"],
            "points_price": points_price,
            "reason": f"Catalog purchase: {item['title']}",
            "shipping_address": item.get("shipping_address"),
        }

        balance_result = db.session.execute(
            text(
                """
                UPDATE driver_sponsor_membership
                SET point_balance = point_balance - :points_price
                WHERE driver_user_id = :driver_user_id
                  AND sponsor_org_id = :sponsor_org_id
                  AND status = 'ACTIVE'
                  AND point_balance >= :points_price
                """
            ),
            purchase_parameters,
        )
        if balance_result.rowcount != 1:
            db.session.rollback()
            flash(
                "Your point balance changed before the purchase completed. "
                "Please review your balance and try again.",
                "error",
            )
            return redirect(url_for("driver_catalog"))

        db.session.execute(
            text(
                """
                UPDATE driver_profile
                SET point_balance = point_balance - :points_price
                WHERE user_id = :driver_user_id
                  AND sponsor_org_id = :sponsor_org_id
                """
            ),
            purchase_parameters,
        )

        order_result = db.session.execute(
            text(
                """
                INSERT INTO purchase_order
                    (driver_user_id, sponsor_org_id, placed_by_user_id,
                     status, total_points, total_usd, shipping_address)
                VALUES
                    (:driver_user_id, :sponsor_org_id, :actor_user_id,
                     'PLACED', :points_price, :price_usd, :shipping_address)
                """
            ),
            purchase_parameters,
        )
        order_id = order_result.lastrowid
        if order_id is None:
            raise RuntimeError("Purchase order ID was not returned")

        line_parameters = {
            **purchase_parameters,
            "order_id": order_id,
        }
        db.session.execute(
            text(
                """
                INSERT INTO order_line
                    (order_id, external_product_id, title, quantity,
                     unit_price_usd, unit_points)
                VALUES
                    (:order_id, :external_product_id, :title, 1,
                     :price_usd, :points_price)
                """
            ),
            line_parameters,
        )
        
        db.session.execute(
            text(
                """
                INSERT INTO point_change
                    (driver_user_id, sponsor_org_id, actor_user_id,
                     points, reason)
                VALUES
                    (:driver_user_id, :sponsor_org_id, :actor_user_id,
                     -:points_price, :reason)
                """
            ),
            purchase_parameters,
        )

        new_balance = item["point_balance"] - points_price
        create_driver_notification(
            driver_user_id=session["user_id"],
            sponsor_org_id=item["sponsor_org_id"],
            notification_type="POINT_CHANGE",
            title="Your points changed",
            message=(
                f"-{points_price} points were used to purchase "
                f"{item['title']}. Your new balance is {new_balance} points."
            ),
            preference="point",
        )
        create_driver_notification(
            driver_user_id=session["user_id"],
            sponsor_org_id=item["sponsor_org_id"],
            notification_type="ORDER_SUMMARY",
            title=f"Order #{order_id} placed",
            message=(
                f"You ordered {item['title']} from {item['sponsor_name']} "
                f"for {points_price} points (${item['price_usd']:.2f}). "
                "The order status is Placed."
            ),
            preference="order",
        )

        write_audit_log(
            category="ORDER",
            actor_user_id=get_audit_actor_id(),
            target_user_id=session["user_id"],
            sponsor_org_id=item["sponsor_org_id"],
            success=True,
            reason=f"Driver purchased {item['title']}",
            detail={
                "action": "ORDER_PLACED",
                "order_id": order_id,
                "catalog_item_id": catalog_item_id,
                "product_title": item["title"],
                "points_spent": points_price,
                "previous_balance": item["point_balance"],
                "new_balance": new_balance,
                "order_status": "PLACED",
                "impersonation": session.get("impersonator_admin_id") is not None,
            },
        )

        db.session.commit()

    except Exception:
        db.session.rollback()
        app.logger.exception("Driver catalog purchase failed")
        return "Unable to complete this purchase right now.", 500

    flash(
        f"{item['title']} was purchased successfully for "
        f"{points_price} points.",
        "success",
    )
    return redirect(url_for("driver_order_detail", order_id=order_id))


@app.get("/api/catalog/items")
@driver_required
def catalog_items_api():
    """Return a filtered, sorted page from the driver's sponsor catalog."""

    try:
        options = get_catalog_request_options()
    except ValueError as exc:
        return {"message": str(exc)}, 400

    try:
        catalog_items, total_items = get_driver_catalog_page(
            driver_user_id=session["user_id"],
            **options,
        )
    except Exception:
        db.session.rollback()
        app.logger.exception("Catalog API database error")
        return {"message": "Unable to load catalog right now."}, 500

    total_pages = (
        (total_items + options["page_size"] - 1)
        // options["page_size"]
        if total_items > 0
        else 0
    )

    return {
        "items": catalog_items,
        "pagination": {
            "page": options["page"],
            "pageSize": options["page_size"],
            "totalItems": total_items,
            "totalPages": total_pages,
        },
    }

# 23319 - Protect stored passwords
@app.cli.command("set-password")
@click.argument("email")
def set_password(email):
    """Hash and store a password for an existing user."""
    password = click.prompt("New password", hide_input=True, confirmation_prompt=True)
    validation_errors = get_password_validation_errors(password)
    if validation_errors:
        requirements = ", ".join(validation_errors)
        raise click.ClickException(f"Password must include {requirements}.")

    result = db.session.execute(
        text("UPDATE app_user SET password_hash = :hash WHERE email = :email"),
        {"hash": generate_password_hash(password), "email": email.strip().lower()},
    )
    db.session.commit()
    click.echo("Password updated." if result.rowcount else "No user with that email.")


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")


