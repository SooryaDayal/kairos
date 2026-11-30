# KAIROS

KAIROS is a Network and System Security academic project. The Flask portal combines
password authentication with a custom six-digit HMAC-SHA256 TOTP that rotates every
60 seconds. The CustomTkinter authenticator generates the same codes offline, using
the device clock and a locally encrypted secret.

## Run locally

Python 3.13 was used for verification. The desktop app needs Tk support. Run the
commands from the repository root.

### Windows PowerShell

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m server.setup
.\.venv\Scripts\python.exe -m server
```

Open [the KAIROS portal](http://127.0.0.1:5000). In a second terminal, launch the
desktop authenticator.

```powershell
.\.venv\Scripts\python.exe -m authenticator
```

### macOS or Linux

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m server.setup
.venv/bin/python -m server
```

In a second terminal, run `.venv/bin/python -m authenticator`. If your Python
installation omits Tk, install its Tk bindings first.

## Demonstrate the workflow

1. Register a demo account in the portal and sign in with its password.
2. On the setup page, scan the QR with a compatible authenticator or expand **Manual
   setup and desktop import**. In KAIROS Desktop, create a vault and paste the
   provisioning URI, or choose **Manual secret** and enter a label and the Base32 secret.
3. Enter the six digits shown in the app to activate two-factor authentication and
   open the dashboard. If you copied setup details, clear your clipboard after setup.
4. Sign out, then sign in again. If the enrollment code is still showing, wait for the
   next rotation. KAIROS accepts each time counter at most once per account, including
   the counter used during enrollment.
5. Review the account’s authentication history and security audit events. The dashboard
   shows the most recent entries in UTC.

## Configuration and storage

- `python -m server.setup` fills missing keys in the ignored `.env` file and preserves
  existing values. Environment variables take precedence. See `.env.example`.
- `KAIROS_MASTER_KEY` encrypts server-side TOTP secrets with Fernet. Keep it with your
  database backup in separate protected storage. An existing encrypted database needs
  its original key. `KAIROS_SESSION_KEY` signs the browser cookie and is generated
  independently.
- SQLite defaults to `data/kairos.db`. Set `KAIROS_DATABASE_PATH` to select another
  file. The portal initializes or migrates the schema on startup.
- Pending browser sessions expire after 5 minutes and verified sessions after 15
  minutes. The portal rotates the token after each authentication stage and revokes
  it on logout. Forms use CSRF tokens and the cookie uses HttpOnly and SameSite=Lax.
- Registration is limited to 10 attempts per minute per IP. Password and OTP
  checks each allow up to 30 per minute per IP. Five failed password checks or
  five failed OTP checks within five minutes lock that step for five minutes across
  clients. Each step tracks its own failures. The portal uses the connecting IP.
- The desktop vault stores one authenticator profile and uses scrypt and Fernet
  with a separate passphrase. The file is under `%LOCALAPPDATA%\KAIROS` on Windows,
  `~/Library/Application Support/KAIROS` on macOS and
  `${XDG_DATA_HOME:-~/.local/share}/KAIROS` on Linux. Lock the vault when leaving it unattended.

## Demo limits

The launcher binds the Flask development server to loopback over HTTP. For an HTTPS
deployment, use a production WSGI server, configure `KAIROS_TRUSTED_HOSTS`, and set
`KAIROS_COOKIE_SECURE=1`. The demo assumes direct client IPs and synchronized clocks.
It checks only the current time window, so a code submitted at the rollover may
require a retry. Use a QR reader that honors SHA-256 and the 60-second period, or
import the provisioning URI into KAIROS Desktop. The demo has no account recovery,
vault passphrase recovery, or web-based authenticator reset.

## Tests

Run `python -m pytest -q` from the repository root with the virtual environment
active, or use its Python executable directly. The tests use temporary databases,
vault files and generated keys.
