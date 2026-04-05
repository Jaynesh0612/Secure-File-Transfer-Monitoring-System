"""
Secure File Transfer — minimal demo app (local use / coursework).
Run: pip install -r requirements.txt && python app.py
"""
import os
from io import BytesIO
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
DB_PATH = BASE_DIR / "data.db"

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-in-production-use-long-random-string")
_max_mb = max(1, min(512, int(os.environ.get("MAX_UPLOAD_MB", "64"))))
app.config["MAX_CONTENT_LENGTH"] = _max_mb * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAME_SITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get(
    "SESSION_COOKIE_SECURE", ""
).lower() in ("1", "true", "yes")
app.permanent_session_lifetime = timedelta(
    days=max(1, min(30, int(os.environ.get("SESSION_DAYS", "7"))))
)


@app.after_request
def _security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    return response


@app.errorhandler(RequestEntityTooLarge)
def _upload_too_large(_e):
    flash(
        f"That file is larger than the server allows ({_max_mb} MB). "
        "Try a smaller file or ask your administrator to raise MAX_UPLOAD_MB.",
        "error",
    )
    return redirect(url_for("upload")), 303


@app.context_processor
def _template_globals():
    return {"max_upload_mb": _max_mb}


def safe_next_url(target):
    """Only allow same-site relative paths (avoid open redirects)."""
    if not target or not isinstance(target, str):
        return None
    target = target.strip()
    if not target.startswith("/"):
        return None
    if target.startswith("//"):
        return None
    parsed = urlparse(target)
    if parsed.netloc or not parsed.path.startswith("/"):
        return None
    return target


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        _ensure_user_admin_schema(g.db)
        _ensure_file_client_encrypted_column(g.db)
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            is_encrypted INTEGER NOT NULL DEFAULT 0,
            share_token TEXT UNIQUE NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (owner_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS transfer_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id INTEGER,
            action TEXT NOT NULL,
            user_id INTEGER,
            username TEXT,
            ip TEXT,
            detail TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (file_id) REFERENCES files(id),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        """
    )
    db.commit()
    db.close()
    boot = (os.environ.get("BOOTSTRAP_ADMIN_USERNAME") or "").strip()
    if boot:
        conn = sqlite3.connect(DB_PATH)
        try:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
            if cols and "is_admin" not in cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0"
                )
                conn.commit()
            conn.execute(
                "UPDATE users SET is_admin = 1 WHERE username = ?", (boot,)
            )
            conn.commit()
        finally:
            conn.close()


def _ensure_user_admin_schema(db):
    cols = [row[1] for row in db.execute("PRAGMA table_info(users)").fetchall()]
    if not cols:
        return
    if "is_admin" not in cols:
        db.execute(
            "ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0"
        )
        db.commit()


def _ensure_file_client_encrypted_column(db):
    cols = [row[1] for row in db.execute("PRAGMA table_info(files)").fetchall()]
    if not cols:
        return
    if "client_encrypted" not in cols:
        db.execute(
            "ALTER TABLE files ADD COLUMN client_encrypted INTEGER NOT NULL DEFAULT 0"
        )
        db.commit()


CLIENT_ENCRYPT_MAGIC = b"SFT1"


def log_transfer(file_id, action, user_id=None, username=None, detail=None):
    db = get_db()
    db.execute(
        """INSERT INTO transfer_logs (file_id, action, user_id, username, ip, detail, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            file_id,
            action,
            user_id,
            username,
            request.remote_addr or "",
            detail,
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    db.commit()


def encrypt_bytes(data: bytes, password: str) -> bytes:
    import base64

    salt = os.urandom(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480_000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))
    f = Fernet(key)
    return salt + f.encrypt(data)


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    import base64

    if len(blob) < 17:
        raise ValueError("invalid")
    salt, cipher = blob[:16], blob[16:]
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480_000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))
    f = Fernet(key)
    return f.decrypt(cipher)


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    db = get_db()
    row = db.execute(
        "SELECT id, username, is_admin FROM users WHERE id = ?", (uid,)
    ).fetchone()
    return dict(row) if row else None


@app.before_request
def load_user():
    g.user = current_user()


@app.route("/")
def home():
    if g.user:
        return redirect(url_for("dashboard"))
    return render_template("home.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    next_url = safe_next_url(request.args.get("next"))
    if request.method == "POST":
        next_url = safe_next_url(request.form.get("next")) or next_url
    if g.user:
        if next_url:
            return redirect(next_url)
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        if len(username) < 2 or len(username) > 32:
            flash("Username must be 2–32 characters.", "error")
        elif len(password) < 4:
            flash("Password must be at least 4 characters.", "error")
        else:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                    (
                        username,
                        generate_password_hash(password),
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )
                db.commit()
                flash("Account created. You can sign in.", "success")
                if next_url:
                    return redirect(url_for("login", next=next_url))
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username is already taken.", "error")
    return render_template("register.html", next=next_url or "")


@app.route("/login", methods=["GET", "POST"])
def login():
    next_url = safe_next_url(request.args.get("next"))
    if request.method == "POST":
        next_url = safe_next_url(request.form.get("next")) or next_url
    if g.user:
        if next_url:
            return redirect(next_url)
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        db = get_db()
        row = db.execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            session.permanent = True
            session["user_id"] = row["id"]
            log_transfer(None, "LOGIN", row["id"], username, None)
            flash(f"Welcome, {username}.", "success")
            if next_url:
                return redirect(next_url)
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("login.html", next=next_url or "")


@app.route("/logout")
def logout():
    if g.user:
        log_transfer(None, "LOGOUT", g.user["id"], g.user["username"], None)
    session.clear()
    flash("Signed out.", "success")
    return redirect(url_for("home"))


def require_login():
    if not g.user:
        flash("Please sign in.", "error")
        return redirect(url_for("login", next=request.path))
    return None


def require_admin():
    redir = require_login()
    if redir:
        return redir
    if not g.user.get("is_admin"):
        flash("That area is for administrators only.", "error")
        return redirect(url_for("dashboard"))
    return None


@app.route("/dashboard")
def dashboard():
    redir = require_login()
    if redir:
        return redir
    db = get_db()
    rows = db.execute(
        """SELECT id, original_name, is_encrypted, client_encrypted, share_token, created_at
           FROM files WHERE owner_id = ? ORDER BY id DESC""",
        (g.user["id"],),
    ).fetchall()
    files = [dict(r) for r in rows]
    logs = db.execute(
        """SELECT tl.action, tl.username, tl.detail, tl.ip, tl.created_at, f.original_name
           FROM transfer_logs tl
           LEFT JOIN files f ON f.id = tl.file_id
           WHERE tl.user_id = ? OR f.owner_id = ?
           ORDER BY tl.id DESC LIMIT 40""",
        (g.user["id"], g.user["id"]),
    ).fetchall()
    return render_template("dashboard.html", files=files, logs=[dict(r) for r in logs])


@app.route("/admin")
def admin_dashboard():
    redir = require_admin()
    if redir:
        return redir
    db = get_db()
    log_transfer(
        None,
        "ADMIN_DASHBOARD",
        g.user["id"],
        g.user["username"],
        None,
    )
    n_users = db.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
    n_files = db.execute("SELECT COUNT(*) AS c FROM files").fetchone()["c"]
    n_logs = db.execute("SELECT COUNT(*) AS c FROM transfer_logs").fetchone()["c"]
    users = [
        dict(r)
        for r in db.execute(
            "SELECT id, username, created_at, is_admin FROM users ORDER BY id ASC"
        ).fetchall()
    ]
    files = [
        dict(r)
        for r in db.execute(
            """SELECT f.id, f.original_name, f.is_encrypted, f.client_encrypted, f.created_at,
                      f.share_token, u.username AS owner
               FROM files f
               JOIN users u ON u.id = f.owner_id
               ORDER BY f.id DESC"""
        ).fetchall()
    ]
    logs = [
        dict(r)
        for r in db.execute(
            """SELECT tl.id, tl.file_id, tl.action, tl.username, tl.ip, tl.detail,
                      tl.created_at, f.original_name AS file_name
               FROM transfer_logs tl
               LEFT JOIN files f ON f.id = tl.file_id
               ORDER BY tl.id DESC
               LIMIT 400"""
        ).fetchall()
    ]
    return render_template(
        "admin_dashboard.html",
        stats={"users": n_users, "files": n_files, "logs": n_logs},
        users=users,
        files=files,
        logs=logs,
    )


@app.route("/upload", methods=["GET", "POST"])
def upload():
    redir = require_login()
    if redir:
        return redir
    if request.method == "POST":
        f = request.files.get("file")
        if not f or not f.filename:
            flash("Choose a file.", "error")
            return redirect(url_for("upload"))
        raw = f.read()
        if len(raw) < 32 or raw[:4] != CLIENT_ENCRYPT_MAGIC:
            flash(
                "Upload did not complete securely. Use this page so the file can be protected in your browser before it is sent.",
                "error",
            )
            return redirect(url_for("upload"))
        is_enc = 1
        client_enc = 1
        original = secure_filename(f.filename) or "unnamed"
        stored = secrets.token_hex(16)
        path = UPLOAD_DIR / stored
        path.write_bytes(raw)
        token = secrets.token_urlsafe(24)
        db = get_db()
        cur = db.execute(
            """INSERT INTO files (owner_id, original_name, stored_name, is_encrypted,
               client_encrypted, share_token, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                g.user["id"],
                original,
                stored,
                is_enc,
                client_enc,
                token,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        db.commit()
        fid = cur.lastrowid
        log_transfer(
            fid,
            "UPLOAD",
            g.user["id"],
            g.user["username"],
            f"{original} secure_upload client_encrypted=1",
        )
        flash("File uploaded.", "success")
        return redirect(url_for("dashboard"))
    return render_template("upload.html")


@app.route("/share/<int:fid>")
def share_redirect(fid):
    redir = require_login()
    if redir:
        return redir
    db = get_db()
    row = db.execute(
        "SELECT share_token, owner_id FROM files WHERE id = ?", (fid,)
    ).fetchone()
    if not row or row["owner_id"] != g.user["id"]:
        abort(404)
    log_transfer(fid, "SHARE_LINK_VIEW", g.user["id"], g.user["username"], None)
    url = url_for("download_page", token=row["share_token"], _external=True)
    return render_template("share.html", share_url=url, file_id=fid)


@app.route("/get/<token>", methods=["GET", "POST"])
def download_page(token):
    db = get_db()
    row = db.execute(
        """SELECT id, owner_id, original_name, stored_name, is_encrypted, client_encrypted
           FROM files WHERE share_token = ?""",
        (token,),
    ).fetchone()
    if not row:
        abort(404)
    if not g.user:
        flash("Sign in or register to download files.", "error")
        return redirect(url_for("login", next=request.path))
    file_row = dict(row)
    owner = db.execute(
        "SELECT username FROM users WHERE id = ?", (file_row["owner_id"],)
    ).fetchone()
    owner_name = owner["username"] if owner else "?"

    if request.method == "POST":
        if file_row.get("client_encrypted"):
            flash("This file was encrypted in the browser. Use “Decrypt in browser” on the page.", "error")
            return render_template(
                "download.html",
                file=file_row,
                owner_name=owner_name,
                token=token,
            )
        password = request.form.get("password") or ""
        path = UPLOAD_DIR / file_row["stored_name"]
        if not path.is_file():
            flash("File missing on server.", "error")
            return render_template(
                "download.html",
                file=file_row,
                owner_name=owner_name,
                token=token,
            )
        data = path.read_bytes()
        if file_row["is_encrypted"]:
            try:
                data = decrypt_bytes(data, password)
            except (InvalidToken, ValueError):
                flash("Wrong password or file is corrupted.", "error")
                log_transfer(
                    file_row["id"],
                    "DOWNLOAD_FAIL",
                    g.user["id"],
                    g.user["username"],
                    "bad password",
                )
                return render_template(
                    "download.html",
                    file=file_row,
                    owner_name=owner_name,
                    token=token,
                )
        # success: stream download
        log_transfer(
            file_row["id"],
            "DOWNLOAD_OK",
            g.user["id"],
            g.user["username"],
            file_row["original_name"],
        )

        bio = BytesIO(data)
        bio.seek(0)
        return send_file(
            bio,
            as_attachment=True,
            download_name=file_row["original_name"],
        )

    log_transfer(
        file_row["id"],
        "DOWNLOAD_PAGE",
        g.user["id"],
        g.user["username"],
        None,
    )
    return render_template(
        "download.html",
        file=file_row,
        owner_name=owner_name,
        token=token,
    )


@app.route("/get/<token>/ciphertext")
def download_ciphertext(token):
    """Return stored bytes for browser-side decryption (no server decrypt)."""
    db = get_db()
    row = db.execute(
        """SELECT id, owner_id, original_name, stored_name, client_encrypted
           FROM files WHERE share_token = ?""",
        (token,),
    ).fetchone()
    if not row or not row["client_encrypted"]:
        abort(404)
    if not g.user:
        flash("Sign in or register to download files.", "error")
        return redirect(url_for("login", next=request.path))
    path = UPLOAD_DIR / row["stored_name"]
    if not path.is_file():
        abort(404)
    log_transfer(
        row["id"],
        "CLIENT_CIPHER_FETCH",
        g.user["id"],
        g.user["username"],
        row["original_name"],
    )
    return send_file(
        path,
        mimetype="application/octet-stream",
        as_attachment=False,
        max_age=0,
    )


@app.route("/get/<token>/client-decrypt-ack", methods=["POST"])
def client_decrypt_ack(token):
    """Optional beacon after successful in-browser decrypt (for audit)."""
    db = get_db()
    row = db.execute(
        "SELECT id, client_encrypted, original_name FROM files WHERE share_token = ?",
        (token,),
    ).fetchone()
    if not row or not row["client_encrypted"]:
        abort(404)
    if not g.user:
        abort(403)
    log_transfer(
        row["id"],
        "CLIENT_DECRYPT_OK",
        g.user["id"],
        g.user["username"],
        row["original_name"],
    )
    return ("", 204)


@app.route("/delete/<int:fid>", methods=["POST"])
def delete_file(fid):
    redir = require_login()
    if redir:
        return redir
    db = get_db()
    row = db.execute(
        "SELECT stored_name, owner_id FROM files WHERE id = ?", (fid,)
    ).fetchone()
    if not row or row["owner_id"] != g.user["id"]:
        abort(404)
    path = UPLOAD_DIR / row["stored_name"]
    if path.is_file():
        path.unlink()
    db.execute("DELETE FROM files WHERE id = ?", (fid,))
    db.commit()
    log_transfer(fid, "DELETE", g.user["id"], g.user["username"], None)
    flash("File removed.", "success")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
