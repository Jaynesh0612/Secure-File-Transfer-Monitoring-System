# Secure File Transfer & Monitoring System

A Flask web application for **password-protected file sharing** with **browser-side encryption** before upload, **share links**, **per-user dashboards**, and an **admin monitoring** view with transfer logs.

> **Note:** Intended for **local use**, coursework, or private demos. Set a strong `SECRET_KEY` and turn off debug before any real deployment.

## Features

- **Accounts** — Register, login, logout; sessions with configurable lifetime
- **Secure uploads** — Files are encrypted in the browser before they are sent; the server stores ciphertext
- **Dashboard** — List your files, share links, and recent transfer activity
- **Sharing** — Token-based download links for recipients
- **Admin** — Aggregated stats, user/file lists, and audit-style transfer logs (monitoring)
- **Security headers** — X-Content-Type-Options, X-Frame-Options, Referrer-Policy, etc.

## Tech stack

- **Python 3** + [Flask](https://flask.palletsprojects.com/)
- **SQLite** (`data.db`) for users, file metadata, and logs
- **cryptography** (Fernet / PBKDF2) on the server; client-side crypto in `static/client_crypto.js`

## Requirements

- Python 3.10+ recommended  
- Dependencies listed in `requirements.txt`

## Quick start

```bash
cd secure-file-transfer
python -m venv .venv
```

**Windows (PowerShell):**

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

**macOS / Linux:**

```bash
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

The first run creates `data.db` and the `uploads/` folder locally. **Do not commit** those — they are listed in `.gitignore`.

## Environment variables (optional)

| Variable | Purpose |
|----------|---------|
| `SECRET_KEY` | Flask session signing key. **Required for production** (use a long random string). |
| `MAX_UPLOAD_MB` | Max upload size in MB (clamped between 1 and 512; default `64`). |
| `SESSION_DAYS` | Session lifetime in days (clamped 1–30; default `7`). |
| `SESSION_COOKIE_SECURE` | Set to `1` / `true` / `yes` so cookies are only sent over HTTPS (use behind TLS). |

Example (PowerShell):

```powershell
$env:SECRET_KEY = "your-long-random-secret-here"
python app.py
```

## Project layout

```
├── app.py              # Flask app, routes, DB init
├── requirements.txt
├── static/             # CSS, client-side crypto script
├── templates/          # HTML pages (login, dashboard, admin, upload, …)
└── uploads/            # Created at runtime (gitignored)
```

## Security disclaimer

This is a **demonstration** project. For production you would harden hosting (HTTPS, WAF, rate limits), secrets management, backups, and threat modeling. Never expose real user data or commit `data.db` / `uploads/` to a public repository.

## License

No license file is included by default; add one if you intend to open-source the project.
