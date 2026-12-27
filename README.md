# AuthShield

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-2563eb?style=flat-square&logo=python&logoColor=white)
![Flask 3.0+](https://img.shields.io/badge/Flask-3.0%2B-0f172a?style=flat-square&logo=flask&logoColor=white)
![Cryptography 42+](https://img.shields.io/badge/cryptography-42%2B-1d4ed8?style=flat-square)
![RFC 6238 | 4226](https://img.shields.io/badge/RFC-6238%20%7C%204226-0284c7?style=flat-square)
![pytest 20 tests](https://img.shields.io/badge/tests-20%20pytest-059669?style=flat-square&logo=pytest&logoColor=white)
![Localhost only](https://img.shields.io/badge/network-127.0.0.1%20only-3b82f6?style=flat-square)
![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)

A local encrypted 2FA dashboard and TOTP (time-based one-time password) code generator written in Python. Built as a learning project: the TOTP/HOTP algorithms are implemented from the RFCs using only the Python standard library rather than a third-party 2FA package.

## Screenshots

| | |
| --- | --- |
| ![Screenshot 1](screenshots/Screenshot%202026-12-26%20003523.png) | ![Screenshot 2](screenshots/Screenshot%202026-12-26%20003651.png) |
| ![Screenshot 3](screenshots/Screenshot%202026-12-26%20003729.png) | ![Screenshot 4](screenshots/Screenshot%202026-12-26%20003747.png) |
| ![Screenshot 5](screenshots/Screenshot%202026-12-26%20004559.png) | ![Screenshot 6](screenshots/Screenshot%202026-12-26%20004847.png) |

## Features

- **From-scratch OTP math:** TOTP (RFC 6238) and HOTP (RFC 4226) in `totp.py` supporting `SHA1`, `SHA256`, and `SHA512`, plus constant-time verification with ±1 step clock-drift tolerance.
- **Live web dashboard:** Real-time 6- and 8-digit TOTP codes polled every second, countdown progress bars with a 5-second low-time warning highlight, period badges (`15s`–`120s`), client-side search, copy-to-clipboard feedback, and delete confirmations.
- **Modern blue theme:** Responsive layout with automatic light and dark mode (`prefers-color-scheme`), shield header, `Local only` status indicator, and dedicated vault setup/unlock card.
- **Flexible account import:** Add entries using Base32 secret keys (spaces, hyphens, and lowercase accepted; minimum 10 bytes) or `otpauth://totp/` links with custom digits (`6` or `8`), periods (`15`–`120`s), algorithms (`SHA1`/`SHA256`/`SHA512`), and optional name overrides.
- **Practice key helper:** Displays a freshly generated 20-byte (160-bit) random Base32 test secret on the dashboard for quick trials.
- **Encrypted local vault:** Protected by a master password (minimum 10 characters, never saved) using `scrypt` key derivation and `Fernet` authenticated encryption, saved atomically to disk.

## Quick start

Requires **Python 3.10** or newer.

**Windows (PowerShell):**

```powershell
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python app.py
```

**Linux / macOS:**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

Open `http://127.0.0.1:5000` and create a master password.

### Optional configuration

By default, encrypted accounts are stored in `vault.json` in the project directory. Override the location with the `VAULT_PATH` environment variable:

```powershell
# Windows (PowerShell)
$env:VAULT_PATH = "C:\path\to\my-vault.json"
.venv\Scripts\python app.py
```

```bash
# Linux / macOS
VAULT_PATH=/path/to/my-vault.json .venv/bin/python app.py
```

## How TOTP works

1. The service and AuthShield share a Base32-encoded secret key.
2. Both compute `counter = floor(unix_time / period)` (30 seconds by default), packed as an 8-byte big-endian unsigned integer.
3. Both compute `HMAC(secret, counter)` using `SHA1`, `SHA256`, or `SHA512`.
4. Dynamic truncation takes the last 4 bits as an offset and reads a 31-bit integer from there.
5. That integer modulo `10^digits`, zero-padded, produces the 6- or 8-digit code.

## Project layout

| Path | Purpose |
|---|---|
| `totp.py` | RFC 4226 / 6238 HOTP & TOTP generation, `verify()`, Base32 decoding, and `otpauth://totp/` parsing (stdlib only) |
| `vault.py` | Encrypted storage (`scrypt` + `Fernet`), input validation, and atomic `.tmp` writes |
| `app.py` | Flask app factory, `/api/codes` endpoint, session ownership, throttling, and security headers |
| `templates/` | `base.html`, `unlock.html`, and `dashboard.html` |
| `static/` | `style.css` (blue light/dark theme) and `app.js` (polling, local search, copy feedback, expiry highlight, safe DOM rendering) |
| `tests/` | `test_totp.py` and `test_vault_app.py` (20 automated tests) |
| `pytest.ini` | Pytest configuration (`pythonpath = .`, `testpaths = tests`) |
| `requirements.txt` | Runtime and test dependencies (`Flask>=3.0`, `cryptography>=42`, `pytest>=8`) |
| `.gitignore` | Git ignore rules |
| `GUIDE.md` | Additional project notes and walkthrough |
| `dashboard.png` | README screenshot |
| `LICENSE` | MIT License |

## Security design

| Threat | Control |
|---|---|
| Vault file stolen | Fernet encryption; key derived with `scrypt` (`n=2^15`, `r=8`, `p=1`) and a random 16-byte salt |
| Partial write corrupting vault | Atomic write via temporary file and `os.replace()` (`0o600` mode on POSIX) |
| Password guessing in dashboard | 30-second lockout (`HTTP 429`) after 5 failed attempts against an existing vault |
| Cross-site request forgery (CSRF) | Session CSRF token verified with `hmac.compare_digest` on every `POST`, plus `SameSite=Strict` cookie |
| Stale cookie / session reuse | Random per-unlock `owner` token and ephemeral 32-byte Flask `SECRET_KEY` |
| DNS rebinding | Only `127.0.0.1` and `localhost` `Host` headers accepted (`HTTP 403` otherwise) |
| Script injection (XSS) | `textContent` DOM creation (no `innerHTML`), Jinja auto-escaping, and `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; form-action 'self'` |
| Secret exposure via API | `GET /api/codes` returns only `id`, `name`, `period`, `remaining`, and `code` |
| Unattended session | Auto-lock after 5 minutes (`IDLE_LIMIT = 300`) without unlocking, adding, or deleting; checked on the next request (background polling does not reset the timer) |
| Caching / MIME sniffing | `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on all responses |
| Network exposure | Binds strictly to `127.0.0.1:5000`, debug mode off |

## Testing

Run with your virtual environment's Python:

```powershell
# Windows (PowerShell)
.venv\Scripts\python -m pytest -v
```

```bash
# Linux / macOS
.venv/bin/python -m pytest -v
```

The **20 tests** cover:

- **`tests/test_totp.py` (12 tests):** Official RFC 6238 Appendix B test vectors (`SHA1`, `SHA256`, `SHA512`), ±1 step clock-drift verification, forgiving Base32 formatting, invalid secret rejection, and `otpauth://` URI parsing.
- **`tests/test_vault_app.py` (8 tests):** Encryption at rest, short/wrong passwords and locked-vault guards, locked default (`401`), missing CSRF refusal (`403`), foreign `Host` refusal (`403`), add/view/delete/lock lifecycle without leaking secrets, idle auto-lock, and 5-failure throttling.

## Limitations

- **Learning project, not audited:** Use test accounts and practice secrets, not real logins.
- **Local host trust:** Runs over HTTP on `127.0.0.1`; malware or anyone with access to your running machine can read secrets in memory or copied codes on the clipboard.
- **Offline attacks & OS permissions:** The 5-failure throttle does not slow offline guessing on a stolen `vault.json` (use a long password), and `0o600` file permissions apply only on Linux/macOS—not Windows NTFS.
- **Scope:** Single user with no QR scanning, backup/export, or web UI for HOTP (available only in `totp.py`).

## Ideas for later

QR image import, encrypted vault export/backup, automatic clipboard clearing, manual parameter controls for custom digits/periods/algorithms, HOTP counter UI, and a command-line version.

## License

This project is licensed under the [MIT License](LICENSE). Copyright © 2026 Pahan Kalhara Hettiarachchi.
````[cite: 14]
