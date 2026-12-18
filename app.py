import os
import re
import sqlite3
import hmac
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(APP_DIR, "instance", "app.db")

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-only-change-this-before-deployment")
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
)

# The key must be exactly 32 bytes (256 bits), represented as 64 hex characters.
def get_encryption_key():
    raw = os.environ.get("AES_256_KEY")
    if not raw:
        raise RuntimeError("AES_256_KEY is missing. Generate one and set it in your environment.")
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise RuntimeError("AES_256_KEY must be 64 hexadecimal characters.") from exc
    if len(key) != 32:
        raise RuntimeError("AES_256_KEY must decode to exactly 32 bytes.")
    return key

def encrypt_text(plaintext):
    nonce = os.urandom(12)
    ciphertext = AESGCM(get_encryption_key()).encrypt(nonce, plaintext.encode("utf-8"), None)
    return (nonce + ciphertext).hex()

def decrypt_text(value):
    raw = bytes.fromhex(value)
    nonce, ciphertext = raw[:12], raw[12:]
    return AESGCM(get_encryption_key()).decrypt(nonce, ciphertext, None).decode("utf-8")

def get_db():
    if "db" not in g:
        os.makedirs(os.path.dirname(DATABASE), exist_ok=True)
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            encrypted_private_note TEXT NOT NULL
        );
    """)
    db.commit()

@app.before_request
def setup_database():
    init_db()

@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'"
    return response

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped

# Heuristic detector for a classroom demonstration only.
# It does not replace parameterized SQL queries or a proper security review.
SQLI_PATTERNS = [
    r"(\bor\b|\band\b)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+",
    r"(--|/\*|\*/|;)",
    r"\b(union\s+select|drop\s+table|insert\s+into|delete\s+from)\b",
    r"\b(sleep|benchmark)\s*\(",
]

def looks_suspicious(value):
    candidate = value.lower()
    return any(re.search(pattern, candidate, re.IGNORECASE) for pattern in SQLI_PATTERNS)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        private_note = request.form.get("private_note", "").strip()

        if not username or len(username) > 40 or len(password) < 8:
            flash("Enter a username (1–40 characters) and password (at least 8 characters).", "error")
            return render_template("register.html")
        if looks_suspicious(username):
            flash("Suspicious input detected. Registration was stopped.", "error")
            return render_template("register.html")

        try:
            encrypted_note = encrypt_text(private_note)
            db = get_db()
            # SAFE: values are bound separately; user input is never concatenated into SQL.
            db.execute(
                "INSERT INTO users (username, password_hash, encrypted_private_note) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), encrypted_note),
            )
            db.commit()
            flash("Account created. You can now log in.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("That username is already registered.", "error")
        except RuntimeError as exc:
            flash(str(exc), "error")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if looks_suspicious(username):
            flash("Suspicious input detected. Login request was stopped.", "error")
            return render_template("login.html")
        db = get_db()
        # SAFE: parameterized query prevents input from changing the SQL command.
        user = db.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")

@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user = db.execute(
        "SELECT encrypted_private_note FROM users WHERE id = ?",
        (session["user_id"],),
    ).fetchone()
    try:
        private_note = decrypt_text(user["encrypted_private_note"]) if user else ""
    except (InvalidTag, ValueError, RuntimeError):
        private_note = "Unable to decrypt stored note. Check the AES key."
    return render_template("dashboard.html", private_note=private_note)

@app.route("/security-check", methods=["GET", "POST"])
def security_check():
    result = None
    if request.method == "POST":
        code = request.form.get("capability_code", "")
        expected = os.environ.get("SECURITY_TEST_CODE", "")
        sample = request.form.get("sample_input", "")
        if not expected or not hmac.compare_digest(code, expected):
            result = ("denied", "Access denied: valid security test capability code required.")
        elif looks_suspicious(sample):
            result = ("blocked", "Suspicious pattern detected. The sample was blocked and was NOT executed.")
        else:
            result = ("safe", "No known suspicious pattern detected. This is only a basic demonstration.")
    return render_template("security_check.html", result=result)

@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
