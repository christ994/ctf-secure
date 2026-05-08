import sqlite3, os, hashlib, secrets
from flask import (Flask, render_template, request, redirect,
                   url_for, session, send_file, g, abort)
from functools import wraps

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH  = os.path.join(BASE_DIR, "database", "secure.db")

ENIGME_REPONSE_HASH = hashlib.sha256("serviette".encode()).hexdigest()
PDF_PASSWORD_HASH   = hashlib.sha256("S3cur3C0rp@2024!".encode()).hexdigest()

def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_database", None)
    if db: db.close()

def init_db():
    os.makedirs(os.path.join(BASE_DIR, "database"), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tentatives (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            succes INTEGER DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    """)
    admin_pass = hashlib.sha256("AdminSecure2024!".encode()).hexdigest()
    c.execute("SELECT COUNT(*) FROM users")
    if c.fetchone()[0] == 0:
        c.execute("INSERT INTO users (username, password) VALUES (?,?)", ("admin", admin_pass))
    conn.commit()
    conn.close()

init_db()

@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"]  = "nosniff"
    resp.headers["X-Frame-Options"]         = "DENY"
    resp.headers["X-XSS-Protection"]        = "1; mode=block"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
    resp.headers["Referrer-Policy"]         = "no-referrer"
    resp.headers["Cache-Control"]           = "no-store"
    resp.headers.pop("Server", None)
    return resp

def generate_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]

def csrf_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if request.method == "POST":
            token = request.form.get("csrf_token", "")
            if not token or token != session.get("csrf_token"):
                abort(403)
        return f(*args, **kwargs)
    return decorated

app.jinja_env.globals["csrf_token"] = generate_csrf_token

def count_recent_attempts(ip):
    db = get_db()
    row = db.execute("""
        SELECT COUNT(*) FROM tentatives
        WHERE ip=? AND succes=0
        AND created_at > datetime('now', '-10 minutes')
    """, (ip,)).fetchone()
    return row[0]

def log_attempt(ip, succes):
    db = get_db()
    db.execute("INSERT INTO tentatives (ip, succes) VALUES (?,?)", (ip, succes))
    db.commit()

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/enigme", methods=["GET", "POST"])
@csrf_required
def enigme():
    error = None
    if request.method == "POST":
        ip = request.remote_addr
        if count_recent_attempts(ip) >= 10:
            error = "Trop de tentatives. Attendez 10 minutes."
            return render_template("enigme.html", error=error)
        reponse = request.form.get("reponse", "").strip().lower()
        reponse_hash = hashlib.sha256(reponse.encode()).hexdigest()
        if reponse_hash == ENIGME_REPONSE_HASH:
            log_attempt(ip, 1)
            session["enigme_ok"] = True
            return redirect(url_for("mot_de_passe"))
        else:
            log_attempt(ip, 0)
            error = "Mauvaise reponse. Essayez encore !"
    return render_template("enigme.html", error=error)

@app.route("/mot-de-passe", methods=["GET", "POST"])
@csrf_required
def mot_de_passe():
    if not session.get("enigme_ok"):
        return redirect(url_for("enigme"))
    error = None
    if request.method == "POST":
        ip = request.remote_addr
        if count_recent_attempts(ip) >= 10:
            error = "Trop de tentatives. Attendez 10 minutes."
            return render_template("mot_de_passe.html", error=error)
        pwd = request.form.get("password", "").strip()
        pwd_hash = hashlib.sha256(pwd.encode()).hexdigest()
        if pwd_hash == PDF_PASSWORD_HASH:
            log_attempt(ip, 1)
            session["pdf_ok"] = True
            return redirect(url_for("telecharger_pdf"))
        else:
            log_attempt(ip, 0)
            error = "Mot de passe incorrect !"
    return render_template("mot_de_passe.html", error=error)

@app.route("/telecharger")
def telecharger_pdf():
    if not session.get("enigme_ok") or not session.get("pdf_ok"):
        return redirect(url_for("enigme"))
    pdf_path = os.path.realpath(os.path.join(BASE_DIR, "secret_vault", "flag_secret.pdf"))
    vault_dir = os.path.realpath(os.path.join(BASE_DIR, "secret_vault"))
    if not pdf_path.startswith(vault_dir):
        abort(403)
    if not os.path.exists(pdf_path):
        abort(404)
    session.pop("pdf_ok", None)
    return send_file(pdf_path, as_attachment=True, download_name="felicitations.pdf")

@app.route("/secret_vault", defaults={"filename": ""})
@app.route("/secret_vault/<path:filename>")
def block_vault(filename):
    abort(403)
