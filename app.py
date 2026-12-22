"""
Secure Login System (Flask)

Features
- Registration & login with hashed passwords (bcrypt; falls back to scrypt only if bcrypt isn't installed)
- Input validation + SQL-injection protection (parameterized queries only)
- Session management with logout (HttpOnly, SameSite cookies, session fixation protection)
- CSRF protection on every POST form
- Brute-force protection (temporary lockout after 5 failed logins)
- Optional Two-Factor Authentication (TOTP, RFC 6238 - works with Google Authenticator / Authy)

Run:  pip install -r requirements.txt && python app.py   ->  http://127.0.0.1:5000
"""
import os, re, hmac, time, base64, struct, hashlib, secrets, sqlite3
from datetime import timedelta
from urllib.parse import quote
from flask import (Flask, request, session, redirect, url_for, render_template_string,
                   flash, g, abort)

try:
    import bcrypt
    def hash_password(pw): return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12)).decode()
    def check_password(pw, h): return bcrypt.checkpw(pw.encode(), h.encode())
    HASH_ALGO = "bcrypt"
except ImportError:  # keeps the app runnable where bcrypt can't be installed
    from werkzeug.security import generate_password_hash, check_password_hash
    def hash_password(pw): return generate_password_hash(pw, method="scrypt")
    def check_password(pw, h): return check_password_hash(h, pw)
    HASH_ALGO = "scrypt (fallback - install bcrypt!)"

DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "users.db"))
MAX_FAILS, LOCK_SECONDS = 5, 300

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS", "0") == "1",  # set HTTPS=1 in production
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

# ---------------------------------------------------------------- database
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()

def init_db():
    with sqlite3.connect(DB_PATH) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT,
            totp_enabled INTEGER NOT NULL DEFAULT 0,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until REAL NOT NULL DEFAULT 0)""")

# ---------------------------------------------------------------- validation
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")

def validate_registration(username, email, password, confirm):
    errs = []
    if not USERNAME_RE.fullmatch(username): errs.append("Username: 3-30 chars, letters, digits, underscore only.")
    if len(email) > 254 or not EMAIL_RE.fullmatch(email): errs.append("Enter a valid email address.")
    if password != confirm: errs.append("Passwords do not match.")
    if len(password) < 8 or len(password) > 128: errs.append("Password must be 8-128 characters.")
    if not (re.search(r"[a-z]", password) and re.search(r"[A-Z]", password)
            and re.search(r"\d", password) and re.search(r"[^A-Za-z0-9]", password)):
        errs.append("Password needs upper, lower, digit and special character.")
    if username and username.lower() in password.lower(): errs.append("Password must not contain your username.")
    return errs

# ---------------------------------------------------------------- TOTP (RFC 6238, stdlib only)
def new_totp_secret(): return base64.b32encode(secrets.token_bytes(20)).decode()

def totp_at(secret, t=None, step=30, digits=6):
    key = base64.b32decode(secret)
    counter = int((time.time() if t is None else t) // step)
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return str((struct.unpack(">I", h[o:o+4])[0] & 0x7FFFFFFF) % 10**digits).zfill(digits)

def verify_totp(secret, code, window=1):
    code = (code or "").strip()
    if not re.fullmatch(r"\d{6}", code): return False
    now = time.time()
    return any(hmac.compare_digest(totp_at(secret, now + i * 30), code) for i in range(-window, window + 1))

# ---------------------------------------------------------------- CSRF + helpers
def csrf_token():
    if "_csrf" not in session: session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]
app.jinja_env.globals["csrf_token"] = csrf_token

@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        if not sent or not hmac.compare_digest(sent, session.get("_csrf", "")): abort(400, "Invalid CSRF token")

@app.after_request
def security_headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'"
    r.headers["Cache-Control"] = "no-store"
    return r

def current_user():
    uid = session.get("uid")
    if not uid: return None
    return db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()

def login_required(f):
    from functools import wraps
    @wraps(f)
    def w(*a, **k):
        if not current_user(): flash("Please log in first.", "err"); return redirect(url_for("login"))
        return f(*a, **k)
    return w

def start_session(uid):
    session.clear()                     # prevents session fixation
    session.permanent = True
    session["uid"] = uid
    csrf_token()

# ---------------------------------------------------------------- templates
BASE = """<!doctype html><title>Secure Login</title>
<style>body{font-family:system-ui;background:#f3f5f9;display:flex;justify-content:center;padding:40px}
.c{background:#fff;padding:28px 32px;border-radius:12px;box-shadow:0 2px 12px #0001;width:380px}
input{width:100%;padding:10px;margin:6px 0 14px;border:1px solid #ccd;border-radius:8px;box-sizing:border-box}
button{background:#2563eb;color:#fff;border:0;padding:10px 18px;border-radius:8px;cursor:pointer}
.err{background:#fee;color:#a00;padding:8px;border-radius:6px;margin:6px 0}.ok{background:#e8fbe8;color:#070;padding:8px;border-radius:6px;margin:6px 0}
code{background:#eef;padding:2px 6px;border-radius:4px;word-break:break-all}</style>
<div class=c>{% for cat,m in get_flashed_messages(with_categories=true) %}<div class="{{cat}}">{{m}}</div>{% endfor %}
{% block body %}{% endblock %}</div>"""

def page(body):
    return render_template_string(BASE.replace("{% block body %}{% endblock %}", body), **{})

REG = """<h2>Register</h2><form method=post><input type=hidden name=_csrf value="{{csrf_token()}}">
Username<input name=username required maxlength=30>Email<input name=email type=email required>
Password<input name=password type=password required>Confirm password<input name=confirm type=password required>
<button>Create account</button></form><p>Have an account? <a href="{{url_for('login')}}">Log in</a></p>"""
LOGIN = """<h2>Login</h2><form method=post><input type=hidden name=_csrf value="{{csrf_token()}}">
Username<input name=username required>Password<input name=password type=password required>
<button>Log in</button></form><p>New here? <a href="{{url_for('register')}}">Register</a></p>"""
TWOFA = """<h2>Two-factor code</h2><form method=post><input type=hidden name=_csrf value="{{csrf_token()}}">
6-digit code<input name=code inputmode=numeric maxlength=6 autofocus required><button>Verify</button></form>"""
DASH = """<h2>Welcome, {{u.username}}!</h2><p>You are logged in.</p>
<p>2FA: <b>{{'Enabled' if u.totp_enabled else 'Disabled'}}</b></p>
{% if not u.totp_enabled %}<p><a href="{{url_for('setup_2fa')}}">Enable 2FA</a></p>{% endif %}
<form method=post action="{{url_for('logout')}}"><input type=hidden name=_csrf value="{{csrf_token()}}"><button>Logout</button></form>"""
SETUP = """<h2>Set up 2FA</h2><p>Add this key to Google Authenticator / Authy (time-based):</p><p><code>{{secret}}</code></p>
<p>Or open: <code>{{uri}}</code></p><form method=post><input type=hidden name=_csrf value="{{csrf_token()}}">
Enter the 6-digit code to confirm<input name=code inputmode=numeric maxlength=6 required><button>Enable 2FA</button></form>"""

# ---------------------------------------------------------------- routes
@app.route("/")
def index(): return redirect(url_for("dashboard" if session.get("uid") else "login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u, e = request.form.get("username", "").strip(), request.form.get("email", "").strip().lower()
        p, c = request.form.get("password", ""), request.form.get("confirm", "")
        errs = validate_registration(u, e, p, c)
        if errs:
            for m in errs: flash(m, "err")
        else:
            try:
                db().execute("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",
                             (u, e, hash_password(p)))
                db().commit()
                flash("Account created. Please log in.", "ok")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Username or email already in use.", "err")
    return page(REG)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        uname, pw = request.form.get("username", "").strip()[:64], request.form.get("password", "")[:128]
        row = db().execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
        generic = "Invalid username or password."
        if row and row["locked_until"] > time.time():
            flash("Account temporarily locked. Try again later.", "err")
        elif row and check_password(pw, row["password_hash"]):
            db().execute("UPDATE users SET failed_attempts=0, locked_until=0 WHERE id=?", (row["id"],)); db().commit()
            if row["totp_enabled"]:
                session.clear(); session["pending_uid"] = row["id"]; csrf_token()
                return redirect(url_for("verify_2fa"))
            start_session(row["id"]); return redirect(url_for("dashboard"))
        else:
            if row:
                fails = row["failed_attempts"] + 1
                lock = time.time() + LOCK_SECONDS if fails >= MAX_FAILS else 0
                db().execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                             (0 if lock else fails, lock, row["id"])); db().commit()
            else:
                hash_password(pw)   # equalise timing for unknown users
            flash(generic, "err")
    return page(LOGIN)

@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    uid = session.get("pending_uid")
    if not uid: return redirect(url_for("login"))
    if request.method == "POST":
        row = db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        if row and verify_totp(row["totp_secret"], request.form.get("code")):
            start_session(uid); return redirect(url_for("dashboard"))
        session["tfa_fails"] = session.get("tfa_fails", 0) + 1
        if session["tfa_fails"] >= 5: session.clear(); flash("Too many attempts. Log in again.", "err"); return redirect(url_for("login"))
        flash("Invalid code.", "err")
    return page(TWOFA)

@app.route("/dashboard")
@login_required
def dashboard(): return render_template_string(BASE.replace("{% block body %}{% endblock %}", DASH), u=current_user())

@app.route("/setup-2fa", methods=["GET", "POST"])
@login_required
def setup_2fa():
    u = current_user()
    if u["totp_enabled"]: return redirect(url_for("dashboard"))
    secret = session.get("tmp_totp") or new_totp_secret(); session["tmp_totp"] = secret
    if request.method == "POST":
        if verify_totp(secret, request.form.get("code")):
            db().execute("UPDATE users SET totp_secret=?, totp_enabled=1 WHERE id=?", (secret, u["id"])); db().commit()
            session.pop("tmp_totp", None); flash("2FA enabled.", "ok"); return redirect(url_for("dashboard"))
        flash("Invalid code, try again.", "err")
    uri = f"otpauth://totp/SecureLogin:{quote(u['username'])}?secret={secret}&issuer=SecureLogin"
    return render_template_string(BASE.replace("{% block body %}{% endblock %}", SETUP), secret=secret, uri=uri)

@app.route("/logout", methods=["POST"])
def logout():
    session.clear(); flash("You have been logged out.", "ok"); return redirect(url_for("login"))

init_db()
if __name__ == "__main__":
    print("Password hashing:", HASH_ALGO)
    app.run(debug=False)
