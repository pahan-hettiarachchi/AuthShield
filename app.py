"""Local web dashboard. Run: python app.py, then open http://127.0.0.1:5000"""
import hmac
import os
import secrets
import time

from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for

import totp
from vault import Vault

IDLE_LIMIT = 300  # auto-lock after 5 minutes without a user action
MAX_FAILURES = 5
LOCKOUT = 30


def create_app(vault_path="vault.json"):
    app = Flask(__name__)
    app.config.update(SECRET_KEY=secrets.token_bytes(32),
                      SESSION_COOKIE_SAMESITE="Strict")
    vault = Vault(vault_path)
    state = {"owner": None, "seen": 0.0, "failures": 0, "blocked_until": 0.0}

    def logged_in():
        if vault.unlocked and time.monotonic() - state["seen"] > IDLE_LIMIT:
            vault.lock()
        return vault.unlocked and session.get("owner") == state["owner"]

    def start_session():
        state.update(owner=secrets.token_hex(16), seen=time.monotonic(), failures=0)
        session["owner"] = state["owner"]

    def page(error=None, status=200):
        session.setdefault("csrf", secrets.token_hex(16))
        if logged_in():
            html = render_template("dashboard.html", error=error,
                                   suggestion=totp.generate_secret())
        else:
            html = render_template("unlock.html", error=error, new=not vault.exists)
        return html, status

    @app.before_request
    def guard():
        # Rejecting other Host names blocks DNS rebinding attacks
        if request.host.split(":")[0] not in ("127.0.0.1", "localhost"):
            abort(403)
        if request.method == "POST":
            expected = session.get("csrf", "")
            sent = request.form.get("csrf", "")
            if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
                abort(403)

    @app.after_request
    def harden(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index():
        return page()

    @app.post("/unlock")
    def unlock():
        if time.monotonic() < state["blocked_until"]:
            return page("Too many attempts. Wait 30 seconds.", 429)
        password = request.form.get("password", "")
        try:
            if vault.exists:
                vault.unlock(password)
            else:
                if password != request.form.get("confirm", ""):
                    raise ValueError("Passwords do not match")
                vault.create(password)
        except ValueError as error:
            if vault.exists:
                state["failures"] += 1
                if state["failures"] >= MAX_FAILURES:
                    state.update(failures=0, blocked_until=time.monotonic() + LOCKOUT)
            return page(str(error), 401)
        start_session()
        return redirect(url_for("index"))

    @app.post("/add")
    def add():
        if not logged_in():
            abort(401)
        state["seen"] = time.monotonic()
        name = request.form.get("name", "")
        secret = request.form.get("secret", "").strip()
        try:
            if secret.lower().startswith("otpauth://"):
                details = totp.parse_otpauth(secret)
                details["name"] = name.strip() or details["name"]
                vault.add(**details)
            else:
                vault.add(name, secret)
        except ValueError as error:
            return page(str(error), 400)
        return redirect(url_for("index"))

    @app.post("/delete/<account_id>")
    def delete(account_id):
        if not logged_in():
            abort(401)
        state["seen"] = time.monotonic()
        vault.delete(account_id)
        return redirect(url_for("index"))

    @app.post("/lock")
    def lock():
        if logged_in():
            vault.lock()
        session.clear()
        return redirect(url_for("index"))

    @app.get("/api/codes")
    def codes():
        # Polling does not reset the idle timer, so auto-lock still works
        if not logged_in():
            return jsonify(error="locked"), 401
        now = time.time()
        return jsonify([
            {"id": a["id"], "name": a["name"], "period": a["period"],
             "remaining": a["period"] - int(now) % a["period"],
             "code": totp.totp(a["secret"], now, a["period"], a["digits"], a["algorithm"])}
            for a in vault.accounts
        ])

    return app


if __name__ == "__main__":
    # 127.0.0.1 only, debug off: never expose this to a network
    create_app(os.environ.get("VAULT_PATH", "vault.json")).run(host="127.0.0.1", port=5000)
