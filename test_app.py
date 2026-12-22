import os, re, tempfile, time
os.environ["DB_PATH"] = os.path.join(tempfile.mkdtemp(), "t.db")
import app as A
c = A.app.test_client()
passed = 0
def check(name, cond):
    global passed
    print(("PASS" if cond else "FAIL"), "-", name); assert cond, name; passed += 1
def tok(r): return re.search(r'name=_csrf value="([^"]+)"', r.get_data(as_text=True)).group(1)
def post(url, data):
    t = tok(c.get(url)) if "_csrf" not in data else data["_csrf"]
    return c.post(url, data={**data, "_csrf": t}, follow_redirects=True)

check("POST without CSRF token rejected", c.post("/login", data={"username":"a","password":"b"}).status_code == 400)
check("dashboard blocked when logged out", "/login" in c.get("/dashboard", follow_redirects=False).headers["Location"])
r = post("/register", dict(username="alice", email="alice@example.com", password="weak", confirm="weak"))
check("weak password rejected", "Password must be 8-128" in r.get_data(as_text=True))
r = post("/register", dict(username="bob'; DROP TABLE users;--", email="x@y.com", password="Str0ng!Pass1", confirm="Str0ng!Pass1"))
check("malicious username rejected by validation", "Username: 3-30" in r.get_data(as_text=True))
r = post("/register", dict(username="alice", email="alice@example.com", password="Str0ng!Pass1", confirm="Str0ng!Pass1"))
check("valid registration", "Account created" in r.get_data(as_text=True))
r = post("/register", dict(username="alice", email="other@example.com", password="Str0ng!Pass1", confirm="Str0ng!Pass1"))
check("duplicate username rejected", "already in use" in r.get_data(as_text=True))
import sqlite3
h = sqlite3.connect(A.DB_PATH).execute("select password_hash from users where username='alice'").fetchone()[0]
check("password stored hashed (not plaintext)", "Str0ng!Pass1" not in h and len(h) > 40)
print("      hash algorithm in use:", A.HASH_ALGO, "| stored:", h[:25] + "...")

for payload in ["' OR '1'='1", "admin'--", "alice' OR 1=1 --", "' UNION SELECT 1,2,3,4,5,6,7,8--"]:
    r = post("/login", dict(username=payload, password=payload))
    check(f"SQL injection blocked: {payload[:25]}", "Invalid username or password" in r.get_data(as_text=True) and "Welcome" not in r.get_data(as_text=True))
check("users table still intact", sqlite3.connect(A.DB_PATH).execute("select count(*) from users").fetchone()[0] == 1)

r = post("/login", dict(username="alice", password="Wrong!Pass9"))
check("wrong password rejected", "Invalid username or password" in r.get_data(as_text=True))
r = post("/login", dict(username="alice", password="Str0ng!Pass1"))
check("login succeeds", "Welcome, alice" in r.get_data(as_text=True))
r = c.post("/logout", data={"_csrf": tok(c.get("/dashboard"))}, follow_redirects=True)
check("logout works", "logged out" in r.get_data(as_text=True))
check("dashboard blocked after logout", c.get("/dashboard").status_code == 302)

# 2FA
post("/login", dict(username="alice", password="Str0ng!Pass1"))
page = c.get("/setup-2fa").get_data(as_text=True)
secret = re.search(r"<code>([A-Z2-7]{32})</code>", page).group(1)
r = post("/setup-2fa", dict(code="000000"))
check("wrong 2FA setup code rejected", "Invalid code" in r.get_data(as_text=True))
r = post("/setup-2fa", dict(code=A.totp_at(secret)))
check("2FA enabled with valid TOTP", "Enabled" in r.get_data(as_text=True))
check("TOTP matches RFC 6238 test vector", A.totp_at(__import__('base64').b32encode(b"12345678901234567890").decode(), t=59, digits=8) == "94287082")
c.post("/logout", data={"_csrf": tok(c.get("/dashboard"))})
r = post("/login", dict(username="alice", password="Str0ng!Pass1"))
check("login asks for 2FA code", "Two-factor" in r.get_data(as_text=True))
check("dashboard blocked before 2FA", c.get("/dashboard").status_code == 302)
r = post("/verify-2fa", dict(code="123456"))
check("wrong 2FA code rejected", "Invalid code" in r.get_data(as_text=True))
r = post("/verify-2fa", dict(code=A.totp_at(secret)))
check("correct 2FA code grants access", "Welcome, alice" in r.get_data(as_text=True))

# lockout
c2 = A.app.test_client()
def p2(d): 
    t = re.search(r'name=_csrf value="([^"]+)"', c2.get("/login").get_data(as_text=True)).group(1)
    return c2.post("/login", data={**d, "_csrf": t}, follow_redirects=True).get_data(as_text=True)
post("/register", dict(username="carol", email="c@example.com", password="Str0ng!Pass1", confirm="Str0ng!Pass1"))
for _ in range(5): p2(dict(username="carol", password="bad"))
check("account locks after 5 failed attempts", "locked" in p2(dict(username="carol", password="Str0ng!Pass1")))
hdr = c.get("/login").headers
check("security headers set", hdr.get("X-Frame-Options") == "DENY" and "Content-Security-Policy" in hdr)
print(f"\nAll {passed} checks passed.")
