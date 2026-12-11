"""Test fixtures with obviously fake credentials. Scanners flag them anyway."""

ADMIN_PASSWORD = "hunter2-test-only"


def test_login_rejects_wrong_password(client):
    resp = client.post("/login", json={"user": "admin", "password": ADMIN_PASSWORD + "x"})
    assert resp.status_code == 401
