# SecureAuth – Secure User Authentication and Access Management System

**SecureAuth** is a modular, OWASP-aligned Python/Flask web application built as a cybersecurity internship project. It demonstrates practical server-side implementation of authentication, role-based access control (RBAC), password hashing, JWT token lifecycle & revocation, CSRF protection, rate limiting, SQL injection prevention, security headers, and audit logging.

> **Honest Security Disclaimer:** No single web application can be guaranteed 100% secure simply by implementing a checklist of controls. SecureAuth demonstrates industry-standard foundational defenses, and known limitations (such as in-memory rate limiting, SQLite concurrency, and absence of MFA/email verification) are documented transparently in the [Limitations & Future Enhancements](#limitations-and-future-enhancements) section below.

---

## Table of Contents

1. [Problem Statement](#problem-statement)
2. [Project Objectives](#project-objectives)
3. [Key Features](#key-features)
4. [Technologies Used](#technologies-used)
5. [Architecture & Request Flow](#architecture--request-flow)
6. [Database Design](#database-design)
7. [Security Mechanisms Explained Simply](#security-mechanisms-explained-simply)
8. [Project Structure](#project-structure)
9. [Installation & Setup](#installation--setup)
10. [Running the Application](#running-the-application)
11. [Bootstrapping the Initial Admin Account](#bootstrapping-the-initial-admin-account)
12. [Running Automated Security Tests](#running-automated-security-tests)
13. [Screenshots](#screenshots)
14. [Limitations & Future Enhancements](#limitations-and-future-enhancements)
15. [Publishing to GitHub](#publishing-to-github)

---

## Problem Statement

Many beginner web applications store passwords in plain text, skip server-side authorization checks, concatenate raw user input into SQL queries, omit CSRF protections, or leave session tokens valid even after logout. These mistakes map directly to high-severity vulnerabilities in the **OWASP Top 10** (such as Broken Access Control, Cryptographic Failures, Injection, and Identification & Authentication Failures).

## Project Objectives

- Build a complete, functional user authentication and access management web application.
- Implement real server-side security controls rather than relying on frontend validation or hidden UI buttons.
- Protect stored credentials and session tokens using modern cryptography (`bcrypt`, signed JWTs with expiration & revocation).
- Prevent common attacks including SQL Injection, brute-force logins, email enumeration, CSRF, open redirects, and mass assignment.
- Verify every critical security control with automated `pytest` tests.

## Key Features

- **Module 1 – User Registration:** Strong password enforcement, input validation, duplicate email/username prevention, live password strength meter, and salted `bcrypt` hashing.
- **Module 2 – Secure Login:** `bcrypt` verification, signed JWT access tokens in `HttpOnly` cookies (and Bearer header API support), login rate limiting (`5 per minute`), and generic error messages to prevent email enumeration.
- **Module 3 – User Dashboard & Account Management:** Personal dashboard, profile editor (protected against mass assignment), secure password change with automatic JWT token rotation, and personal security activity history.
- **Module 4 – Admin Dashboard & RBAC:** Backend-enforced `admin` role checks, security operations metrics, user search/filtering using parameterized SQLAlchemy queries, account activation/deactivation, account deletion, self-lockout protection, and audit log viewer.
- **Module 5 – Secure Logout:** Server-side JWT revocation using a persistent `token_blocklist` table plus cookie clearing so revoked tokens can never access protected endpoints again.
- **Custom Error Pages:** Safe `403 Unauthorized`, `404 Not Found`, and `500 Internal Server Error` pages that never expose stack traces, SQL queries, or internal configuration.

## Technologies Used

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| Backend | Python 3.11+ / Flask 3.1 | Web application framework & blueprints |
| Auth & Tokens | Flask-JWT-Extended 4.7 | Signed JWT creation, cookie/header verification, blocklist callbacks |
| Password Hashing | Flask-Bcrypt 1.0 | Salted adaptive password hashing (cost factor 12) |
| Database / ORM | SQLite + Flask-SQLAlchemy 3.1 | Parameterized ORM queries preventing SQL injection |
| CSRF Defense | Flask-WTF 1.2 | Per-session CSRF tokens on state-changing HTML forms |
| Rate Limiting | Flask-Limiter 3.12 | Brute-force mitigation on login & registration routes |
| Config | python-dotenv 1.1 | Loading secrets from environment variables |
| Frontend | HTML5, CSS3, JavaScript, Bootstrap 5.3 | Responsive cybersecurity-themed UI |
| Testing | pytest 8.3 | Automated functional & security verification suite |

## Architecture & Request Flow

```text
Browser / API Client
        │
        ▼
HTTP Security Headers Middleware (CSP, X-Frame-Options, nosniff, Referrer-Policy)
        │
        ▼
Rate Limiter (Flask-Limiter) & CSRF Guard (Flask-WTF)
        │
        ▼
JWT Verification + Token Blocklist Check (Flask-JWT-Extended)
        │
        ▼
RBAC Decorators (@active_user_required / @admin_required)
        │
        ▼
Route Blueprints (main / auth / user / admin) + Validation Layer
        │
        ▼
SQLAlchemy ORM (Parameterized Queries) ──► SQLite Database (instance/secureauth.db)
        │
        ▼
Security Audit Log (security_events table)
```

## Database Design

SecureAuth uses three relational tables managed via SQLAlchemy ORM:

1. **`users`**
   - `id` (Integer, PK)
   - `username` (String, Unique, Indexed)
   - `email` (String, Unique, Indexed)
   - `password_hash` (String – salted bcrypt hash only)
   - `role` (String – `user` or `admin`)
   - `is_active` (Boolean – deactivated accounts are immediately blocked)
   - `full_name`, `bio` (Optional profile fields)
   - `failed_login_attempts` (Integer)
   - `last_login_at`, `created_at`, `updated_at` (Timestamps)

2. **`token_blocklist`**
   - `id` (Integer, PK)
   - `jti` (String, Unique, Indexed – JWT unique ID)
   - `token_type` (String)
   - `user_id` (FK -> `users.id`)
   - `created_at`, `expires_at` (Timestamps)

3. **`security_events`**
   - `id` (Integer, PK)
   - `event_type` (String, Indexed – e.g. `LOGIN_FAILED`, `UNAUTHORIZED_ACCESS`, `LOGOUT`)
   - `user_id` (FK -> `users.id`)
   - `actor_email`, `ip_address`, `user_agent`
   - `severity` (`INFO`, `WARNING`, `CRITICAL`)
   - `details` (String)
   - `created_at` (Timestamp, Indexed)

## Security Mechanisms Explained Simply

1. **Password Hashing (`bcrypt`):** Instead of saving your actual password, the app scrambles it with a random "salt" using a deliberately slow math algorithm. Even if the database is leaked, attackers cannot easily reverse the password.
2. **JWT Authentication & Blocklist:** After login, the server gives you a digitally signed pass (JWT) that expires in 30 minutes. When you log out or change your password, the server records that pass's ID (`jti`) in a "blocked passes" table so it cannot be reused.
3. **Role-Based Access Control (RBAC):** Hiding an "Admin" button in HTML is not security. Every admin route on the server checks the database to confirm the caller is active and has `role == 'admin'`, returning `403 Forbidden` otherwise.
4. **SQL Injection Prevention:** Instead of gluing user input into SQL text strings, SQLAlchemy treats user input strictly as data parameters. Inputs like `' OR '1'='1` are searched literally and cannot alter the query.
5. **Input Validation & Mass Assignment Prevention:** Every username, email, password, and profile field is validated on the server. Profile updates only accept an explicit allow-list of fields so users cannot send `role=admin` to promote themselves.
6. **CSRF Protection:** State-changing forms require a hidden cryptographic `csrf_token` tied to the user's session, preventing malicious third-party websites from submitting actions on a logged-in user's behalf.
7. **Secure Cookies:** Web JWT cookies are marked `HttpOnly` (hidden from JavaScript to reduce XSS theft), `SameSite=Lax`, and `Secure` in production (HTTPS only).
8. **Security Headers:** Responses include `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`.
9. **Rate Limiting & Safe Error Messages:** Login is limited to 5 attempts per minute per IP, and both unknown emails and wrong passwords return the exact same message: `"Invalid email or password."`
10. **Audit Logging:** Important security events are recorded with severity levels so administrators can spot failed logins or unauthorized access attempts.

## Project Structure

```text
SecureAuth/
├── app/
│   ├── __init__.py            # App factory, extensions, JWT callbacks, headers, CLI commands
│   ├── config.py              # Environment-based configurations (dev, prod, testing)
│   ├── models.py              # User, TokenBlocklist, SecurityEvent ORM models
│   ├── routes/
│   │   ├── main.py            # Home & 403 unauthorized routes
│   │   ├── auth.py            # Register, login, logout + /api/auth/* endpoints
│   │   ├── user.py            # Dashboard, profile, change password
│   │   └── admin.py           # Admin dashboard, user management, toggle/delete
│   ├── security/
│   │   ├── decorators.py      # active_user_required, admin_required
│   │   └── validation.py      # Input validators, open-redirect guard, audit logger
│   ├── templates/             # Jinja2 + Bootstrap 5 templates
│   │   ├── base.html
│   │   ├── index.html
│   │   ├── unauthorized.html
│   │   ├── auth/              # login.html, register.html
│   │   ├── user/              # dashboard.html, profile.html, change_password.html
│   │   ├── admin/             # dashboard.html, users.html
│   │   └── errors/            # 404.html, 500.html
│   └── static/
│       ├── css/style.css      # Navy/blue/white cybersecurity theme
│       └── js/app.js          # Password toggles, strength meter, confirm dialogs
├── tests/
│   ├── conftest.py            # Isolated pytest fixtures
│   └── test_security.py       # 15+ automated security tests
├── instance/                  # SQLite database (gitignored)
├── requirements.txt
├── .env.example
├── .gitignore
├── run.py
└── README.md
```

## Installation & Setup

1. **Navigate to the project folder:**
   ```bash
   cd SecureAuth
   ```
2. **Create and activate a virtual environment:**
   - Windows (PowerShell):
     ```powershell
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     ```
   - macOS / Linux:
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```
3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
4. **Configure environment variables:**
   Copy `.env.example` to `.env` and replace the placeholder keys with strong random values:
   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

## Running the Application

```bash
python run.py
```
Then open `http://127.0.0.1:5000` in your browser.

## Bootstrapping the Initial Admin Account

No hardcoded admin credentials exist in the codebase. Create the first administrator account securely using the built-in Flask CLI command:

```bash
# Option A: Interactive prompts (recommended)
flask --app run create-admin

# Option B: Using environment variables from .env (remove ADMIN_PASSWORD afterward)
flask --app run create-admin --username security_admin --email admin@example.com
```

Additional maintenance CLI commands:
- `flask --app run init-db` — Initialize database tables.
- `flask --app run purge-expired-tokens` — Remove expired entries from `token_blocklist`.

## Running Automated Security Tests

```bash
pytest -v
```

The test suite verifies:
- Successful user registration & password hashing (`bcrypt`)
- Duplicate email rejection
- Successful login & authenticated profile retrieval
- Invalid login rejection with identical non-enumerating error messages
- JWT expiration & revocation on logout
- Unauthorized access prevention (missing/tampered tokens)
- Backend RBAC enforcement on admin routes & audit log creation
- SQL injection resistance on login and admin search
- Strict input validation (email, username, weak password)
- Account deactivation blocking both existing tokens and new logins
- HTTP security headers presence
- Login rate limiting (`429 Too Many Requests`)
- Mass-assignment protection on profile updates
- CSRF protection enforcement

## Screenshots

Run the app locally and save screenshots inside a `docs/screenshots/` folder to showcase:
1. Home Page (`docs/screenshots/home.png`)
2. Registration Page with live password strength meter (`docs/screenshots/register.png`)
3. Login Page (`docs/screenshots/login.png`)
4. User Dashboard (`docs/screenshots/user-dashboard.png`)
5. Admin Dashboard & Audit Log (`docs/screenshots/admin-dashboard.png`)
6. User Management (`docs/screenshots/admin-users.png`)

## Limitations & Future Enhancements

Honest limitations of this internship prototype:
- **In-Memory Rate Limiter:** By default, `Flask-Limiter` stores counters in memory, which resets on restart and does not share state across multiple workers. *Enhancement:* Configure Redis (`RATELIMIT_STORAGE_URI=redis://...`).
- **SQLite Database:** Suitable for local demos and single-process apps, not high-concurrency production. *Enhancement:* Migrate to PostgreSQL with encrypted connections.
- **No MFA / Email Verification:** Accounts become active immediately without email ownership verification or TOTP 2FA. *Enhancement:* Add email verification tokens and TOTP-based 2FA (`pyotp`).
- **No Refresh Token Rotation:** Only short-lived access tokens are issued. *Enhancement:* Add refresh tokens with reuse detection.
- **HTTP in Local Dev:** `JWT_COOKIE_SECURE` is `false` locally over HTTP. Always deploy behind HTTPS with `FLASK_ENV=production` and `JWT_COOKIE_SECURE=true`.
- **CDN Assets:** Bootstrap 5 and Google Fonts are loaded from CDNs. *Enhancement:* Self-host assets or add Subresource Integrity (SRI) hashes for strict supply-chain security.

## Publishing to GitHub

1. Double-check that `.env` and `instance/*.db` are **not** staged (they are listed in `.gitignore`).
2. Initialize and push your repository:
   ```bash
   git init
   git add .
   git commit -m "Initial commit: SecureAuth secure authentication web application"
   git branch -M main
   git remote add origin https://github.com/<your-username>/SecureAuth.git
   git push -u origin main
   ```
