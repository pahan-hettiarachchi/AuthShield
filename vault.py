"""Encrypted storage. The master password is never saved anywhere."""
import base64
import json
import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

import totp

MIN_PASSWORD = 10


class Vault:
    def __init__(self, path):
        self.path = Path(path)
        self._fernet = None
        self._salt = None
        self.accounts = []

    @property
    def exists(self):
        return self.path.exists()

    @property
    def unlocked(self):
        return self._fernet is not None

    @staticmethod
    def _make_fernet(password, salt):
        # scrypt is deliberately slow and memory-hungry, which hinders guessing
        kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
        return Fernet(base64.urlsafe_b64encode(kdf.derive(password.encode())))

    def create(self, password):
        if self.exists:
            raise ValueError("Vault already exists")
        if len(password) < MIN_PASSWORD:
            raise ValueError(f"Master password needs at least {MIN_PASSWORD} characters")
        self._salt = secrets.token_bytes(16)
        self._fernet = self._make_fernet(password, self._salt)
        self.accounts = []
        self._save()

    def unlock(self, password):
        data = json.loads(self.path.read_text())
        salt = base64.b64decode(data["salt"])
        fernet = self._make_fernet(password, salt)
        try:
            plain = fernet.decrypt(data["data"].encode())
        except InvalidToken:
            raise ValueError("Wrong password or damaged vault") from None
        self._salt, self._fernet = salt, fernet
        self.accounts = json.loads(plain)

    def lock(self):
        self._fernet = None
        self._salt = None
        self.accounts = []

    def add(self, name, secret, digits=6, period=30, algorithm="SHA1"):
        self._require_unlocked()
        name = name.strip()
        if not name:
            raise ValueError("Account name is required")
        if digits not in (6, 8):
            raise ValueError("Digits must be 6 or 8")
        if not 15 <= period <= 120:
            raise ValueError("Period must be 15 to 120 seconds")
        if algorithm not in totp.ALGORITHMS:
            raise ValueError("Unsupported algorithm")
        if len(totp.decode_secret(secret)) < 10:
            raise ValueError("Secret is too short")
        account = {"id": secrets.token_hex(8), "name": name, "secret": secret,
                   "digits": digits, "period": period, "algorithm": algorithm}
        self.accounts.append(account)
        self._save()
        return account["id"]

    def delete(self, account_id):
        self._require_unlocked()
        self.accounts = [a for a in self.accounts if a["id"] != account_id]
        self._save()

    def _require_unlocked(self):
        if not self.unlocked:
            raise PermissionError("Vault is locked")

    def _save(self):
        token = self._fernet.encrypt(json.dumps(self.accounts).encode())
        payload = {"salt": base64.b64encode(self._salt).decode(), "data": token.decode()}
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(payload, handle)
        os.replace(tmp, self.path)  # atomic: never leaves a half-written vault
