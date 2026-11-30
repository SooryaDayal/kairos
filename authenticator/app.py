"""CustomTkinter interface for the offline KAIROS authenticator."""

import time
import tkinter as tk

import customtkinter as ctk

from authenticator.provisioning import import_profile, manual_profile
from authenticator.vault import Vault, VaultError, vault_path
from server.auth.totp import TIME_STEP, generate_totp, get_remaining_time


BACKGROUND = "#090f11"
PANEL = "#111a1d"
FIELD = "#0c1416"
BORDER = "#2b3e40"
TEXT = "#edf5f2"
MUTED = "#a7bab9"
TEAL = "#74ead2"
ERROR = "#ffb3ab"


class Authenticator(ctk.CTk):
    def __init__(self, path=None):
        super().__init__(fg_color=BACKGROUND)
        self.title("KAIROS Authenticator")
        self.geometry("480x600")
        self.minsize(420, 550)
        self.path = path if path is not None else vault_path()
        self.vault = None
        self.screen = None
        self.timer = None

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=30, pady=(24, 16))
        ctk.CTkLabel(
            header, text="K A I R O S", text_color=TEAL,
            font=ctk.CTkFont(size=16, weight="bold"),
        ).pack(side="left")
        self.lock_button = self.button(header, "Lock", self.lock, quiet=True, width=66)
        self.lock()

    def page(self, title, description=None):
        if self.timer is not None:
            self.after_cancel(self.timer)
            self.timer = None
        if self.screen is not None:
            self.screen.destroy()
        self.screen = ctk.CTkFrame(self, fg_color=PANEL, corner_radius=18, border_width=1, border_color=BORDER)
        self.screen.pack(fill="both", expand=True, padx=24, pady=(0, 24))
        self.body = ctk.CTkFrame(self.screen, fg_color="transparent")
        self.body.pack(fill="both", expand=True, padx=24, pady=24)
        ctk.CTkLabel(
            self.body, text=title, text_color=TEXT,
            font=ctk.CTkFont(size=27, weight="bold"), anchor="w",
        ).pack(fill="x")
        if description:
            ctk.CTkLabel(
                self.body, text=description, text_color=MUTED,
                font=ctk.CTkFont(size=14), anchor="w", justify="left", wraplength=318,
            ).pack(fill="x", pady=(6, 12))

    def entry(self, label, *, masked=False):
        ctk.CTkLabel(self.body, text=label, anchor="w", text_color=TEXT).pack(fill="x", pady=(8, 2))
        field = ctk.CTkEntry(
            self.body, height=38, fg_color=FIELD, border_color=BORDER, text_color=TEXT,
            show="*" if masked else "",
        )
        field.pack(fill="x")
        return field

    def button(self, parent, text, command, *, quiet=False, width=140):
        return ctk.CTkButton(
            parent, text=text, command=command, width=width, height=38,
            fg_color="transparent" if quiet else TEAL, hover_color="#203633" if quiet else "#a0f6e4",
            text_color=TEAL if quiet else "#092823",
            border_color=BORDER, border_width=1 if quiet else 0,
            font=ctk.CTkFont(size=14, weight="bold"),
        )

    def error_label(self):
        return ctk.CTkLabel(self.body, text="", text_color=ERROR, anchor="w", justify="left", wraplength=318)

    def lock(self):
        self.vault = None
        self.lock_button.pack_forget()
        creating = not self.path.exists()
        self.page(
            "Create local vault" if creating else "Unlock local vault",
            "Choose a passphrase to encrypt your authenticator on this device."
            if creating else "Enter your vault passphrase to view your authentication code.",
        )
        password = self.entry("Vault passphrase", masked=True)
        confirmation = self.entry("Confirm passphrase", masked=True) if creating else None
        if creating:
            ctk.CTkLabel(
                self.body, text="Use 12–128 characters.", text_color=MUTED, anchor="w",
            ).pack(fill="x", pady=(3, 0))

        def unlock(_event=None):
            try:
                if creating:
                    if password.get() != confirmation.get():
                        raise VaultError("The passphrases do not match.")
                    self.vault = Vault.create(self.path, password.get())
                else:
                    self.vault = Vault.unlock(self.path, password.get())
            except VaultError as error:
                status.configure(text=str(error))
                return
            except OSError:
                status.configure(text="The vault file could not be opened or saved.")
                return
            self.lock_button.pack(side="right")
            if self.vault.profile is None:
                self.enrollment()
            else:
                self.codes()

        self.button(self.body, "Create vault" if creating else "Unlock", unlock).pack(fill="x", pady=(16, 0))
        status = self.error_label()
        status.pack(fill="x", pady=(6, 0))
        (confirmation if creating else password).bind("<Return>", unlock)
        password.focus_set()

    def enrollment(self, mode="Provisioning URI"):
        replacing = self.vault.profile is not None
        self.page(
            "Replace authenticator" if replacing else "Add an authenticator",
            "Get the provisioning URI or setup secret from the enrollment page in the KAIROS portal.",
        )
        selector = ctk.CTkSegmentedButton(
            self.body, values=["Provisioning URI", "Manual secret"], command=self.enrollment,
            fg_color=FIELD, selected_color="#21524a", selected_hover_color="#2a655b",
            unselected_color=FIELD, unselected_hover_color="#203633", text_color=TEXT,
        )
        selector.pack(fill="x", pady=(0, 6))
        selector.set(mode)
        manual = mode == "Manual secret"
        label = self.entry("Account label") if manual else None
        secret = self.entry("Base32 setup secret" if manual else "Provisioning URI", masked=True)

        def save(_event=None):
            try:
                profile = manual_profile(label.get(), secret.get()) if manual else import_profile(secret.get())
                self.vault.set_profile(profile)
            except ValueError as error:
                status.configure(text=str(error))
                return
            except OSError:
                status.configure(text="The vault file could not be saved.")
                return
            self.codes()

        self.button(
            self.body, "Replace authenticator" if replacing else "Save authenticator", save
        ).pack(fill="x", pady=(14, 0))
        if replacing:
            self.button(self.body, "Cancel", self.codes, quiet=True).pack(fill="x", pady=(8, 0))
        status = self.error_label()
        status.pack(fill="x", pady=(6, 0))
        secret.bind("<Return>", save)
        (label if manual else secret).focus_set()

    def codes(self):
        self.page("Authenticator code", self.vault.profile.label)
        self.ring = tk.Canvas(self.body, width=154, height=154, bg=PANEL, highlightthickness=0)
        self.ring.pack(pady=(4, 8))
        bounds = (8, 8, 146, 146)
        self.ring.create_oval(*bounds, outline=BORDER, width=7)
        self.arc = self.ring.create_arc(*bounds, start=90, style=tk.ARC, outline=TEAL, width=7)
        self.seconds = self.ring.create_text(77, 66, fill=TEXT, font=("Segoe UI", 25, "bold"))
        self.ring.create_text(77, 96, text="SECONDS", fill=MUTED, font=("Segoe UI", 9))
        self.code = ctk.CTkLabel(
            self.body, text_color=TEAL, font=ctk.CTkFont(family="Consolas", size=46, weight="bold"),
        )
        self.code.pack()
        ctk.CTkLabel(
            self.body, text="Generated offline · Renews every 60 seconds", text_color=MUTED,
        ).pack(pady=(0, 14))
        self.button(self.body, "Change setup", self.enrollment, quiet=True).pack()
        self.tick()

    def tick(self):
        now = time.time()
        remaining = (TIME_STEP - now % TIME_STEP) / TIME_STEP
        self.ring.itemconfigure(self.arc, extent=-min(359.9, 360 * remaining))
        self.ring.itemconfigure(self.seconds, text=str(get_remaining_time(now)))
        code = generate_totp(self.vault.profile.secret, timestamp=now)
        self.code.configure(text=f"{code[:3]} {code[3:]}")
        self.timer = self.after(150, self.tick)


def main():
    ctk.set_appearance_mode("Dark")
    Authenticator().mainloop()
