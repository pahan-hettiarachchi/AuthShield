import re

import pytest

import app as app_module
from vault import Vault

PASSWORD = "correct horse battery"
SECRET = "JBSWY3DPEHPK3PXP"


def test_secrets_are_encrypted_on_disk(tmp_path):
    vault = Vault(tmp_path / "v.json")
    vault.create(PASSWORD)
    vault.add("Demo", SECRET)
    raw = (tmp_path / "v.json").read_text()
    assert SECRET not in raw and "Demo" not in raw
    reopened = Vault(tmp_path / "v.json")
    reopened.unlock(PASSWORD)
    assert reopened.accounts[0]["name"] == "Demo"


def test_wrong_and_short_passwords(tmp_path):
    vault = Vault(tmp_path / "v.json")
    with pytest.raises(ValueError):
        vault.create("short")
    vault.create(PASSWORD)
    vault.lock()
    with pytest.raises(ValueError):
        vault.unlock("wrong password!")
    with pytest.raises(PermissionError):
        vault.add("Demo", SECRET)


@pytest.fixture
def client(tmp_path):
    return app_module.create_app(tmp_path / "v.json").test_client()


def csrf(client):
    client.get("/")
    with client.session_transaction() as session:
        return session["csrf"]


def create(client):
    return client.post("/unlock", data={
        "csrf": csrf(client), "password": PASSWORD, "confirm": PASSWORD})


def test_locked_by_default(client):
    assert client.get("/api/codes").status_code == 401


def test_post_without_csrf_is_refused(client):
    assert client.post("/unlock", data={"password": PASSWORD}).status_code == 403


def test_foreign_host_is_refused(client):
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 403


def test_add_view_delete_lock(client):
    assert create(client).status_code == 302
    token = csrf(client)
    client.post("/add", data={"csrf": token, "name": "Demo", "secret": SECRET})
    account = client.get("/api/codes").get_json()[0]
    assert re.fullmatch(r"\d{6}", account["code"])
    assert "secret" not in account
    client.post(f"/delete/{account['id']}", data={"csrf": token})
    assert client.get("/api/codes").get_json() == []
    client.post("/lock", data={"csrf": token})
    assert client.get("/api/codes").status_code == 401


def test_idle_auto_lock(client, monkeypatch):
    create(client)
    monkeypatch.setattr(app_module, "IDLE_LIMIT", -1)
    assert client.get("/api/codes").status_code == 401


def test_repeated_failures_are_throttled(client):
    create(client)
    token = csrf(client)
    client.post("/lock", data={"csrf": token})
    token = csrf(client)
    statuses = [client.post("/unlock", data={"csrf": token, "password": "nope"}).status_code
                for _ in range(6)]
    assert statuses == [401] * 5 + [429]
