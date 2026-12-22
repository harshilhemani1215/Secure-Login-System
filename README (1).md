# Secure Login System (Flask)

A small web app that shows how to build a login system with common security practices: hashed passwords, input validation, SQL injection protection, CSRF protection, brute-force lockout, safe sessions and optional two-factor authentication.

## Features

- **Registration and login** with username, email and password
- **Password hashing** with bcrypt (12 rounds). If bcrypt isn't installed, it falls back to scrypt so the app still runs
- **Input validation** for username, email and password strength
- **SQL injection protection** by using parameterized queries for every database call
- **Session management**
  - HttpOnly and SameSite=Lax cookies (Secure flag can be turned on with `HTTPS=1`)
  - Session is cleared on login to prevent session fixation
  - Sessions expire after 30 minutes
  - Logout is a POST request
- **CSRF protection** with a token checked on every POST form
- **Brute-force protection:** an account is locked for 5 minutes after 5 failed logins
- **Optional two-factor authentication (TOTP, RFC 6238)** that works with Google Authenticator or Authy
- **Security headers:** `X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`, `Cache-Control: no-store`
- **Generic error messages** ("Invalid username or password") so attackers can't tell which usernames exist

## Project Files

| File | Description |
|------|-------------|
| `app.py` | The whole application (routes, database, validation, 2FA) |
| `test_app.py` | Automated security tests |
| `requirements.txt` | Python dependencies |
| `users.db` | SQLite database, created automatically on first run |

## Requirements

- Python 3.8+
- Flask and bcrypt (listed in `requirements.txt`)

## Setup and Run

```
pip install -r requirements.txt
python app.py
```

Then open http://127.0.0.1:5000 in your browser.

### Optional environment variables

| Variable | Purpose |
|----------|---------|
| `SECRET_KEY` | Key used to sign sessions. If not set, a random one is generated on each start, so everyone is logged out when the app restarts |
| `HTTPS` | Set to `1` to mark session cookies as Secure (use this when running behind HTTPS) |
| `DB_PATH` | Custom location for the SQLite database file |

## How to Use

1. Go to `/register` and create an account.
2. Log in at `/login`.
3. On the dashboard, click **Enable 2FA** to turn on two-factor authentication.
4. Add the shown key to Google Authenticator or Authy, enter the 6-digit code to confirm, and 2FA is enabled.
5. From then on, login asks for a 6-digit code after the password.

### Password rules

- 8 to 128 characters
- At least one uppercase letter, lowercase letter, digit and special character
- Must not contain the username

### Routes

| Route | Description |
|-------|-------------|
| `/register` | Create an account |
| `/login` | Log in |
| `/verify-2fa` | Enter the 2FA code (only after a correct password) |
| `/dashboard` | Protected page, needs login |
| `/setup-2fa` | Enable two-factor authentication |
| `/logout` | Log out (POST only) |

## How It Works

- **Passwords** are never stored in plain text. Only the salted hash is saved in the database.
- **Login flow:** the username is looked up with a parameterized query, the password is checked against the hash, and failed attempts are counted. After 5 failures the account is locked for 5 minutes. For unknown usernames the app still does a hash so the response time doesn't reveal whether the user exists.
- **2FA:** a random secret is generated and shared with the authenticator app. Codes are made with HMAC-SHA1 from the secret and the current 30-second time window, and the server accepts the previous, current and next window to allow for clock drift. After 5 wrong codes the user has to log in again.
- **CSRF:** each session has a random token that is placed in every form and compared on every POST request.

## Testing

```
python test_app.py
```

The test script runs 25 checks, including:

- POST requests without a CSRF token are rejected
- Protected pages are blocked when logged out
- Weak passwords and malicious usernames are rejected
- Passwords are stored hashed
- Four SQL injection payloads fail and the users table stays intact
- Login, logout and session handling work
- 2FA setup and login work, and the TOTP code matches the RFC 6238 test vector
- The account locks after 5 failed attempts
- Security headers are set

## Limitations

- There is no password reset or email verification.
- The lockout is per account, so someone could lock another user out by entering wrong passwords for them. There is no per-IP rate limiting.
- The 2FA secret is stored in the database as plain text, and there are no backup codes or QR code.
- A used 2FA code can be reused within its time window.
- It uses Flask's built-in server and SQLite, so it is meant for learning and demos. A production version should use a proper WSGI server, HTTPS and a stronger database setup.

## Possible Improvements

- Email verification and password reset
- Rate limiting by IP address (for example with Flask-Limiter)
- Encrypt the 2FA secret and add backup codes
- Show a QR code for authenticator setup
- Log security events such as failed logins

## What I Learned

- Why passwords must be hashed and salted, and how bcrypt differs from plain hashing
- How parameterized queries stop SQL injection
- How CSRF tokens and secure cookies protect sessions
- How TOTP two-factor authentication works under the hood
- How to write tests for security features
