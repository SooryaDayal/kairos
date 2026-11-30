"""Exercise the desktop screens when Tk has a display."""

import tkinter as tk

import customtkinter as ctk
import pytest

from authenticator.app import Authenticator
from server.auth.enrollment import build_provisioning_uri
from server.auth.totp import generate_secret, generate_totp


def entries(app):
    return [item for item in app.body.winfo_children() if isinstance(item, ctk.CTkEntry)]


def click(app, label):
    button = next(
        item for item in app.body.winfo_children()
        if isinstance(item, ctk.CTkButton) and item.cget("text") == label
    )
    button.invoke()


def test_desktop_vault_and_countdown(tmp_path, monkeypatch):
    ctk.set_appearance_mode("Dark")
    try:
        app = Authenticator(tmp_path / "desktop.vault")
    except tk.TclError as error:
        if "display" in str(error).lower():
            pytest.skip("Tk display unavailable")
        raise
    app.withdraw()
    now = [179]
    monkeypatch.setattr("authenticator.app.time.time", lambda: now[0])
    secret = generate_secret()
    phrase = "desktop-ui-test-passphrase"
    try:
        password, confirmation = entries(app)
        password.insert(0, phrase)
        confirmation.insert(0, phrase)
        click(app, "Create vault")
        (uri,) = entries(app)
        uri.insert(0, build_provisioning_uri("demo", secret))
        click(app, "Save authenticator")
        app.update_idletasks()
        assert app.code.cget("text").replace(" ", "") == generate_totp(secret, 179)
        assert app.ring.itemcget(app.seconds, "text") == "1"

        now[0] = 180
        app.after_cancel(app.timer)
        app.tick()
        assert app.ring.itemcget(app.seconds, "text") == "60"
        assert app.code.cget("text").replace(" ", "") == generate_totp(secret, 180)

        app.lock_button.invoke()
        assert app.vault is None
        assert app.timer is None
        (password,) = entries(app)
        password.insert(0, phrase)
        click(app, "Unlock")
        assert app.vault.profile.secret == secret
        click(app, "Change setup")
        selection = next(
            item for item in app.body.winfo_children() if isinstance(item, ctk.CTkSegmentedButton)
        )
        selection.set("Manual secret", from_button_callback=True)
        label, field = entries(app)
        replacement = generate_secret()
        label.insert(0, "Manual profile")
        field.insert(0, replacement.rstrip("="))
        click(app, "Replace authenticator")
        assert app.code.cget("text").replace(" ", "") == generate_totp(replacement, 180)
    finally:
        if app.timer is not None:
            app.after_cancel(app.timer)
        app.destroy()
