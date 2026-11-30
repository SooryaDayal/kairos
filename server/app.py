"""Flask application factory for the KAIROS portal."""

import os
import secrets

from cryptography.fernet import InvalidToken
from flask import Flask, abort, render_template, request, session
from werkzeug.exceptions import SecurityError

from server.config import DATABASE_PATH, LOCKOUT_DURATION, MAX_LOGIN_ATTEMPTS, SESSION_TIMEOUT
from server.database import initialize_database
from server.portal import portal
from server.security.encryption import get_cipher
from server.security.sessions import load_session


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    if isinstance(request.routing_exception, SecurityError):
        raise request.routing_exception
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return
    expected = session.get("csrf")
    submitted = request.form.get("csrf_token", "")
    if not expected or not secrets.compare_digest(expected.encode(), submitted.encode()):
        abort(400, description="This form has expired. Open the page again and retry.")


def protect_response(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'; object-src 'none'"
    )
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


def create_app(test_config=None):
    app = Flask(__name__)
    trusted_hosts = os.getenv("KAIROS_TRUSTED_HOSTS", "")
    allowed_hosts = [host.strip() for host in trusted_hosts.split(",") if host.strip()]
    app.config.from_mapping(
        SECRET_KEY=os.getenv("KAIROS_SESSION_KEY"),
        DATABASE=os.getenv("KAIROS_DATABASE_PATH") or DATABASE_PATH,
        TRUSTED_HOSTS=allowed_hosts or ["localhost", "127.0.0.1", "[::1]"],
        SESSION_COOKIE_NAME="kairos_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("KAIROS_COOKIE_SECURE") == "1",
        MAX_CONTENT_LENGTH=16 * 1024,
        PENDING_TIMEOUT=300,
        SESSION_TIMEOUT=SESSION_TIMEOUT,
        LOCKOUT_DURATION=LOCKOUT_DURATION,
        MAX_LOGIN_ATTEMPTS=MAX_LOGIN_ATTEMPTS,
        RATE_WINDOW=60,
        IP_LIMITS={"registration": 10, "password": 30, "otp": 30},
    )
    if test_config:
        app.config.update(test_config)

    if len(app.config["SECRET_KEY"] or "") < 32:
        raise RuntimeError("Configure KAIROS_SESSION_KEY with at least 32 characters.")
    try:
        get_cipher()
    except (ValueError, RuntimeError):
        raise RuntimeError("Configure KAIROS_MASTER_KEY with a valid Fernet key.") from None

    initialize_database(app.config["DATABASE"])
    app.register_blueprint(portal)
    app.jinja_env.globals["csrf_token"] = csrf_token
    app.before_request(check_csrf)
    app.before_request(load_session)
    app.after_request(protect_response)

    @app.errorhandler(InvalidToken)
    def secret_unavailable(_error):
        app.logger.error("A stored authenticator secret could not be decrypted.")
        return render_template(
            "error.html",
            title="Authenticator unavailable",
            message="The server could not open this authenticator. Contact the system operator.",
        ), 503

    @app.errorhandler(400)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    def request_error(error):
        if isinstance(error, SecurityError):
            return "Invalid request host.", 400
        return render_template(
            "error.html", title=error.name, message=error.description
        ), error.code

    return app
