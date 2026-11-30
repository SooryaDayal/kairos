"""Browser routes for registration and the two-step authentication flow."""

import base64

from flask import (
    Blueprint, current_app, flash, g, redirect, render_template, request, session, url_for,
)

from server.auth.enrollment import begin_enrollment, confirm_enrollment
from server.auth.second_factor import authenticate_second_factor
from server.auth.users import authenticate_user, register_user, validate_username
from server.database import get_connection
from server.security.limits import audit, limit_ip, lockout_remaining, record_attempt
from server.security.sessions import find_session, issue_session, revoke_session, set_browser_session


portal = Blueprint("portal", __name__)

AUTH_EVENTS = ("PASSWORD_AUTHENTICATION", "TOTP_AUTHENTICATION", "SIGN_IN", "SIGN_OUT")


def destination(identity):
    if identity is None:
        return "login"
    if identity["stage"] == "verified" and identity["totp_enabled"]:
        return "dashboard"
    return "verify" if identity["totp_enabled"] else "enroll"


def go(page):
    return redirect(url_for(f"portal.{page}"), code=303)


def rate_limited(seconds):
    return (
        render_template(
            "error.html",
            title="Too many attempts",
            message=f"Wait {seconds} seconds before trying again.",
        ),
        429,
        {"Retry-After": str(seconds)},
    )


@portal.get("/")
def index():
    return go(destination(g.identity))


@portal.route("/register", methods=["GET", "POST"])
def register():
    if g.identity is not None:
        return go(destination(g.identity))
    if request.method == "GET":
        return render_template("credentials.html", registering=True)

    db = current_app.config["DATABASE"]
    with get_connection(db) as connection:
        connection.execute("BEGIN IMMEDIATE")
        retry = limit_ip(connection, "registration", request.remote_addr or "local")
    if retry:
        return rate_limited(retry)

    username = request.form.get("username", "")
    success, message = register_user(username, request.form.get("password", ""), db)
    if not success:
        return render_template(
            "credentials.html", registering=True, error=message, username=username[:32]
        ), 400

    flash("Account created. Sign in to set up your authenticator.")
    return go("login")


@portal.route("/login", methods=["GET", "POST"])
def login():
    if g.identity is not None:
        return go(destination(g.identity))
    if request.method == "GET":
        return render_template("credentials.html", registering=False)

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    user = None
    with get_connection(current_app.config["DATABASE"]) as connection:
        connection.execute("BEGIN IMMEDIATE")
        retry = limit_ip(connection, "password", request.remote_addr or "local")
        if not retry and validate_username(username):
            username = username.lower()
            retry = lockout_remaining(connection, "password", username)
            if not retry:
                user = authenticate_user(username, password, connection=connection)
                account = connection.execute(
                    "SELECT id FROM users WHERE username = ?", (username,)
                ).fetchone()
                retry = record_attempt(
                    connection, "password", username, user is not None,
                    account["id"] if account else None,
                )
        if user is not None:
            token = issue_session(connection, user["id"], "pending")

    if retry:
        return rate_limited(retry)
    if user is None:
        return render_template(
            "credentials.html", registering=False,
            error="The username or password was incorrect.", username=username[:32],
        ), 401

    set_browser_session(token)
    return go("verify" if user["totp_enabled"] else "enroll")


def second_step(page):
    target = destination(g.identity)
    if target != page:
        return go(target)

    enrolling = page == "enroll"
    error = None
    token = None
    retry = 0
    with get_connection(current_app.config["DATABASE"]) as connection:
        connection.execute("BEGIN IMMEDIATE")
        current = find_session(connection)
        target = destination(current)
        if target != page:
            return go(target)
        user_id = current["user_id"]

        if request.method == "POST":
            subject = str(user_id)
            retry = limit_ip(connection, "otp", request.remote_addr or "local", user_id)
            retry = retry or lockout_remaining(connection, "otp", subject)
            if not retry:
                otp = request.form.get("otp", "")
                verify = confirm_enrollment if enrolling else authenticate_second_factor
                success = verify(user_id, otp, connection=connection)
                if enrolling and not success:
                    audit(connection, user_id, "TOTP_ENROLLMENT", "FAILED")
                retry = record_attempt(connection, "otp", subject, success, user_id)
                if success:
                    token = issue_session(connection, user_id, "verified")
                    audit(connection, user_id, "SIGN_IN", "SUCCESS")
                else:
                    error = "That code could not be verified. Use the current, unused code."

        if enrolling and token is None and not retry:
            enrollment = begin_enrollment(user_id, connection=connection)

    if retry:
        return rate_limited(retry)
    if token is not None:
        set_browser_session(token)
        return go("dashboard")

    setup = None
    if enrolling:
        setup = {
            "secret": enrollment["secret"].rstrip("="),
            "uri": enrollment["uri"],
            "qr": base64.b64encode(enrollment["qr_code"]).decode("ascii"),
        }
    return render_template("challenge.html", setup=setup, error=error), 401 if error else 200


@portal.route("/enroll", methods=["GET", "POST"])
def enroll():
    return second_step("enroll")


@portal.route("/verify", methods=["GET", "POST"])
def verify():
    return second_step("verify")


@portal.get("/dashboard")
def dashboard():
    target = destination(g.identity)
    if target != "dashboard":
        return go(target)

    user_id = g.identity["user_id"]
    with get_connection(current_app.config["DATABASE"]) as connection:
        history = connection.execute(
            """
            SELECT event, status, timestamp FROM audit_logs
            WHERE user_id = ? AND event IN (?, ?, ?, ?)
            ORDER BY id DESC LIMIT 10
            """,
            (user_id, *AUTH_EVENTS),
        ).fetchall()
        events = connection.execute(
            """
            SELECT event, status, timestamp FROM audit_logs
            WHERE user_id = ? ORDER BY id DESC LIMIT 20
            """,
            (user_id,),
        ).fetchall()
    return render_template("dashboard.html", history=history, events=events)


@portal.post("/logout")
def logout():
    if g.identity is not None:
        with get_connection(current_app.config["DATABASE"]) as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = find_session(connection)
            if current is not None:
                revoke_session(connection)
                if current["stage"] == "verified":
                    audit(connection, current["user_id"], "SIGN_OUT", "SUCCESS")
    session.clear()
    return go("login")
