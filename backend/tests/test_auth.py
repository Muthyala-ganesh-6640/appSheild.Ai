from tests.conftest import register_and_login


def test_register_login_refresh_and_me(client):
    data, headers = register_and_login(client, "alice@example.com", "Alice")
    assert data["user"]["email"] == "alice@example.com"
    assert "access_token" in data
    assert "refresh_token" in data

    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["name"] == "Alice"

    # Login works
    login_res = client.post(
        "/api/auth/login",
        json={"email": "alice@example.com", "password": "StrongPass!123"},
    )
    assert login_res.status_code == 200

    # Refresh token works
    ref_res = client.post("/api/auth/refresh", json={"refresh_token": data["refresh_token"]})
    assert ref_res.status_code == 200
    assert ref_res.json()["access_token"]

    # Refresh token cannot be used as access token
    bad_use = client.get("/api/auth/me", headers={"Authorization": f"Bearer {data['refresh_token']}"})
    assert bad_use.status_code == 401


def test_auth_protection_and_validation(client):
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/websites").status_code == 401

    # Weak password rejected
    weak = client.post(
        "/api/auth/register",
        json={"name": "Bob", "email": "bob@example.com", "password": "weak"},
    )
    assert weak.status_code == 422 or weak.status_code == 400

    # Duplicate email rejected
    register_and_login(client, "dup@example.com")
    dup = client.post(
        "/api/auth/register",
        json={"name": "Dup", "email": "dup@example.com", "password": "StrongPass!123"},
    )
    assert dup.status_code == 409

    # Wrong password rejected
    _, _ = register_and_login(client, "carol@example.com")
    wrong = client.post(
        "/api/auth/login",
        json={"email": "carol@example.com", "password": "WrongPassword!1"},
    )
    assert wrong.status_code == 401
