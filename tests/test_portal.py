import base64
import re
from concurrent.futures import ThreadPoolExecutor
from html import unescape
from threading import Barrier

import pytest
from cryptography.fernet import Fernet

from authenticator.provisioning import import_profile
from server.app import create_app
from server.auth.totp import generate_totp
from server.database import get_connection
from server.security.sessions import token_hash


PASSWORD = "portal-test-password"
ACCOUNT = "demo_user"
ORIGIN = "http://localhost"
TEST_SECRET = base64.b32encode(bytes(range(32))).decode()


@pytest.fixture
def clock(monkeypatch):
    now = [1_800_000_000]
    monkeypatch.setattr("time.time", lambda: now[0])
    monkeypatch.setattr("server.auth.enrollment.generate_secret", lambda: TEST_SECRET)
    return now


@pytest.fixture
def app(tmp_path, monkeypatch, clock):
    monkeypatch.setenv("KAIROS_MASTER_KEY", Fernet.generate_key().decode())
    return create_app({
        "TESTING": True,
        "SECRET_KEY": Fernet.generate_key().decode(),
        "DATABASE": tmp_path / "portal.sqlite3",
        "SESSION_COOKIE_SECURE": False,
        "TRUSTED_HOSTS": ["localhost"],
    })


def csrf(client, path):
    response = client.get(path)
    assert response.status_code == 200
    return re.search(r'name="csrf_token" value="([^"]+)"', response.text)[1]


def post(client, path, **data):
    return client.post(path, data={"csrf_token": csrf(client, path), **data})


def credentials(client, path, username=ACCOUNT, password=PASSWORD):
    return post(client, path, username=username, password=password)


def cookie(client):
    return client.get_cookie("kairos_session").value


def client_with_cookie(app, value):
    client = app.test_client()
    client.set_cookie("kairos_session", value)
    return client


def enroll(client):
    assert credentials(client, "/register").location == "/login"
    assert credentials(client, "/login").location == "/enroll"
    response = post(client, "/enroll", otp=generate_totp(TEST_SECRET))
    assert response.location == "/dashboard"


def codes():
    correct = generate_totp(TEST_SECRET)
    wrong = f"{(int(correct) + 1) % 1_000_000:06d}"
    return correct, wrong


def test_end_to_end_workflow(app, clock):
    client = app.test_client()
    assert client.get("/dashboard").location == "/login"
    assert client.get("/enroll").location == "/login"
    assert client.get("/verify").location == "/login"
    assert credentials(client, "/register").location == "/login"
    anonymous_csrf = csrf(client, "/login")
    anonymous_cookie = cookie(client)
    signed_in = credentials(client, "/login")
    assert signed_in.location == "/enroll"
    assert cookie(client) != anonymous_cookie
    assert client.get("/dashboard").location == "/enroll"

    page = client.get("/enroll")
    assert page.headers["Cache-Control"] == "no-store"
    assert page.headers["Referrer-Policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
    assert page.headers["X-Content-Type-Options"] == "nosniff"
    image = re.search(r'data:image/png;base64,([A-Za-z0-9+/=]+)', page.text)[1]
    assert base64.b64decode(image).startswith(b"\x89PNG\r\n\x1a\n")
    uri = unescape(re.search(r'id="setup-uri" value="([^"]+)"', page.text)[1])
    assert import_profile(uri).secret == TEST_SECRET
    assert csrf(client, "/enroll") != anonymous_csrf
    pending = cookie(client)

    with client.session_transaction() as browser:
        pending_token = browser["token"]
        assert TEST_SECRET not in repr(browser)
    with get_connection(app.config["DATABASE"]) as connection:
        stored = connection.execute("SELECT token_hash FROM web_sessions").fetchone()
        assert stored["token_hash"] == token_hash(pending_token)
        assert pending_token != stored["token_hash"]

    otp, wrong = codes()
    assert client.post("/enroll", data={"csrf_token": anonymous_csrf, "otp": otp}).status_code == 400
    rejection = post(client, "/enroll", otp=wrong)
    assert rejection.status_code == 401
    assert uri == unescape(re.search(r'id="setup-uri" value="([^"]+)"', rejection.text)[1])
    assert post(client, "/enroll", otp=otp).location == "/dashboard"
    assert cookie(client) != pending
    assert client_with_cookie(app, pending).get("/dashboard").location == "/login"

    dashboard = client.get("/dashboard")
    for text in ("Authentication history", "Security audit events", "Authenticator enrollment", "Failed"):
        assert text in dashboard.text
    for private in (TEST_SECRET.rstrip("="), uri, PASSWORD):
        assert private not in dashboard.text
    assert client.get("/enroll").location == "/dashboard"
    assert client.get("/logout").status_code == 405
    assert client.post("/logout", data={}).status_code == 400
    authenticated = cookie(client)
    assert client.post("/logout", data={"csrf_token": csrf(client, "/dashboard")}).location == "/login"
    assert client_with_cookie(app, authenticated).get("/dashboard").location == "/login"

    assert credentials(client, "/login").location == "/verify"
    assert client.get("/dashboard").location == "/verify"
    assert post(client, "/verify", otp=otp).status_code == 401
    clock[0] += 60
    assert post(client, "/verify", otp=generate_totp(TEST_SECRET)).location == "/dashboard"
    assert "Signed out" in client.get("/dashboard").text


def test_session_expiry_and_cookie_flags(app, clock):
    app.config["SESSION_COOKIE_SECURE"] = True
    client = app.test_client()
    response = client.get("/login", base_url=ORIGIN.replace("http:", "https:"))
    for flag in ("HttpOnly", "SameSite=Lax", "Secure"):
        assert flag in response.headers["Set-Cookie"]
    assert "max-age=" in response.headers["Strict-Transport-Security"]

    app.config["SESSION_COOKIE_SECURE"] = False
    assert credentials(client, "/register").location == "/login"
    assert credentials(client, "/login").location == "/enroll"
    clock[0] += app.config["PENDING_TIMEOUT"]
    assert client.get("/enroll").location == "/login"
    assert credentials(client, "/login").location == "/enroll"
    assert post(client, "/enroll", otp=generate_totp(TEST_SECRET)).location == "/dashboard"
    clock[0] += app.config["SESSION_TIMEOUT"]
    assert client.get("/dashboard").location == "/login"


def test_csrf_host_validation_and_account_isolation(app):
    client = app.test_client()
    other = app.test_client()
    assert client.get("/login", base_url="http://untrusted.example").status_code == 400
    assert client.post("/register", data={"username": ACCOUNT, "password": PASSWORD}).status_code == 400
    assert client.post("/register", data={"csrf_token": csrf(other, "/register")}).status_code == 400
    assert client.post("/register", data={"csrf_token": "日本語"}).status_code == 400
    enroll(client)
    assert credentials(other, "/register", "second_user").location == "/login"
    assert credentials(other, "/login", "second_user").location == "/enroll"
    assert post(other, "/enroll", otp=generate_totp(TEST_SECRET)).location == "/dashboard"
    assert b"second_user" not in client.get("/dashboard").data
    assert ACCOUNT.encode() not in other.get("/dashboard").data


def test_ip_rate_limit_persists_and_ignores_forwarded_addresses(app, clock):
    app.config["IP_LIMITS"] = {"registration": 1, "password": 1, "otp": 1}
    client = app.test_client()
    assert credentials(client, "/register").location == "/login"
    second = app.test_client()
    response = second.post(
        "/register", data={"csrf_token": csrf(second, "/register")},
        headers={"X-Forwarded-For": "192.0.2.1"},
    )
    assert response.status_code == 429
    assert response.headers["Retry-After"] == str(app.config["RATE_WINDOW"])
    assert credentials(client, "/login").location == "/enroll"
    assert credentials(second, "/login").status_code == 429
    otp, wrong = codes()
    assert post(client, "/enroll", otp=wrong).status_code == 401
    assert post(client, "/enroll", otp=otp).status_code == 429
    clock[0] += app.config["RATE_WINDOW"]
    assert credentials(second, "/register", "second_user").location == "/login"
    assert post(client, "/enroll", otp=generate_totp(TEST_SECRET)).location == "/dashboard"
    assert "Authenticator rate limit" in client.get("/dashboard").text


def test_password_lockout_is_shared_and_expires(app, clock):
    client = app.test_client()
    assert credentials(client, "/register").location == "/login"
    for number in range(app.config["MAX_LOGIN_ATTEMPTS"]):
        client = app.test_client()
        result = credentials(client, "/login", ACCOUNT.upper(), "incorrect-password")
        expected = 429 if number == app.config["MAX_LOGIN_ATTEMPTS"] - 1 else 401
        assert result.status_code == expected
    client = app.test_client()
    assert credentials(client, "/login").status_code == 429
    clock[0] += app.config["LOCKOUT_DURATION"]
    assert credentials(client, "/login").location == "/enroll"
    assert post(client, "/enroll", otp=generate_totp(TEST_SECRET)).location == "/dashboard"
    assert "Password lockout" in client.get("/dashboard").text


def test_otp_lockout_survives_new_pending_sessions(app, clock):
    app.config["LOCKOUT_DURATION"] = 30
    app.config["MAX_LOGIN_ATTEMPTS"] = 2
    client = app.test_client()
    enroll(client)
    clock[0] += 60
    first = app.test_client()
    second = app.test_client()
    assert credentials(first, "/login").location == "/verify"
    assert credentials(second, "/login").location == "/verify"
    otp, wrong = codes()
    assert post(first, "/verify", otp=wrong).status_code == 401
    assert post(second, "/verify", otp=wrong).status_code == 429
    assert post(first, "/verify", otp=otp).headers["Retry-After"] == "30"
    assert first.get("/dashboard").location == "/verify"
    clock[0] += 30
    assert post(first, "/verify", otp=otp).location == "/dashboard"
    assert "Authenticator lockout" in first.get("/dashboard").text


def test_concurrent_requests_accept_a_counter_once(app, clock):
    enroll(app.test_client())
    clock[0] += 60
    clients = [app.test_client(), app.test_client()]
    for client in clients:
        assert credentials(client, "/login").location == "/verify"
    barrier = Barrier(2)
    otp = generate_totp(TEST_SECRET)

    def verify(client):
        token = csrf(client, "/verify")
        barrier.wait(timeout=5)
        return client.post("/verify", data={"otp": otp, "csrf_token": token}).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(verify, clients)) == [303, 401]
