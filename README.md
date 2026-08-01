# Osto CLI Login System

A secure, containerized command-line login system built in **Go**. Features user registration, bcrypt password hashing, optional TOTP-based two-factor authentication (Google Authenticator compatible), account lockout, and session management — all persisted in a SQLite database running inside Docker.

---

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Quick Start](#quick-start)
- [Commands Reference](#commands-reference)
- [Configuration](#configuration)
- [Security Details](#security-details)
- [Database Schema](#database-schema)
- [Running Tests](#running-tests)
- [Project Structure](#project-structure)
- [Troubleshooting](#troubleshooting)

---

## Features

- **User Registration** with username and bcrypt-hashed password (cost 12)
- **Login** with username + password, plus optional TOTP code
- **TOTP 2FA** — enable/disable via Google Authenticator or any RFC 6238 app
- **Account Lockout** — 5 failed attempts locks the account for 15 minutes
- **Session Management** — configurable timeout (default 30 minutes)
- **Interactive CLI** — tab-completion, command history, masked password input
- **Fully Containerized** — SQLite data persisted via Docker named volume
- **Unit Tested** — coverage for auth, lockout, TOTP enrollment, and validation

---

## Requirements

- [Docker](https://docs.docker.com/get-docker/) (with Docker Compose v2)

No local Go installation is needed — the build happens inside the container.

---

## Quick Start

### 1. Clone the repository

```bash
git clone https://github.com/vishnukothakapu/cli-login-system.git
cd cli-login-system
```

### 2. Build the Docker image

```bash
docker compose build
```

### 3. Run the application

```bash
docker compose run --rm cli-app
```

This attaches an interactive terminal to the container and connects it to the
persistent SQLite volume (`sqlite_data`). Data survives container restarts.

### Alternative: Run as a long-lived background container

```bash
docker compose up -d
docker exec -it osto-cli-login /app/cli-login-app
```

---

## Commands Reference

### Before Login

| Command    | Description                                      |
|------------|--------------------------------------------------|
| `register` | Create a new user account                        |
| `login`    | Authenticate (password + optional TOTP code)     |
| `help`     | Show available commands                          |
| `exit`     | Quit the program                                 |

### After Login

| Command       | Description                                           |
|---------------|-------------------------------------------------------|
| `whoami`      | Display username, dates, 2FA status, session expiry   |
| `enable-2fa`  | Enroll TOTP — shows QR code, then confirms with code  |
| `disable-2fa` | Remove TOTP — requires current code to confirm        |
| `logout`      | End the current session                               |
| `help`        | Show available commands                               |
| `exit`        | End session and quit                                  |

### Example Session

```
  ╔═══════════════════════════════════════════╗
  ║         Osto CLI Login System             ║
  ║   Secure · Containerized · Go-powered     ║
  ╚═══════════════════════════════════════════╝

Type 'help' to see available commands.

❯ register
  Username: alice
  Password: ********
  ✓ Registration successful! You can now log in.

❯ login
  Username: alice
  Password: ********
  TOTP Code (press Enter to skip):
  ✓ Login successful!

  ┌─────────────────────────────────────────────┐
  │            Account Information               │
  ├─────────────────────────────────────────────┤
  │  Username:    alice                          │
  │  Registered:  01 Aug 2026 12:00 IST          │
  │  2FA:         Disabled                       │
  │  Last Login:  Never                          │
  │  Session:     01 Aug 2026 12:30 IST          │
  └─────────────────────────────────────────────┘

[alice]❯ enable-2fa
  [QR code displayed here]
  Or enter this secret manually: JBSWY3DPEHPK3PXP

  To confirm your authenticator is set up correctly,
  enter the 6-digit code shown in your app: 482910
  ✓ 2FA enabled successfully! Your account is now protected.

[alice]❯ logout
  ✓ Logged out successfully.
```

---

## Configuration

All configuration is done via environment variables, which can be set in
`docker-compose.yml` or passed at runtime.

| Variable                  | Default | Description                          |
|---------------------------|---------|--------------------------------------|
| `DB_PATH`                 | `/data/cli_login.db` | Path to the SQLite database |
| `SESSION_TIMEOUT_MINUTES` | `30`    | Session duration in minutes          |

**Override session timeout at runtime:**

```bash
docker compose run --rm -e SESSION_TIMEOUT_MINUTES=60 cli-app
```

---

## Security Details

| Mechanism         | Implementation                                                 |
|-------------------|----------------------------------------------------------------|
| Password hashing  | bcrypt with cost factor 12                                     |
| Session tokens    | 256-bit cryptographically random hex strings                   |
| Account lockout   | 5 failed attempts → locked for 15 minutes                      |
| Session expiry    | Configurable timeout; expired sessions deleted on access       |
| TOTP              | RFC 6238 compliant, 30-second window (via `pquerna/otp`)       |
| 2FA enrollment    | Two-step: QR shown → user confirms code → secret saved         |
| 2FA disable       | Requires current TOTP code to prevent silent downgrade attacks |
| DB integrity      | Foreign keys + WAL mode enabled via SQLite DSN                 |

---

## Database Schema

```sql
-- Stores user credentials and security state
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT    UNIQUE NOT NULL,
    password_hash   TEXT    NOT NULL,
    totp_secret     TEXT,
    totp_enabled    INTEGER DEFAULT 0,
    failed_attempts INTEGER DEFAULT 0,
    locked_until    DATETIME,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_login      DATETIME
);

-- Tracks active login sessions
CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT     PRIMARY KEY,
    user_id    INTEGER  NOT NULL,
    expires_at DATETIME NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
```

---

## Running Tests

Tests require Go and gcc to be installed locally (or run inside the builder
container). To run locally:

```bash
go test ./internal/auth/... -v
```

To run tests inside Docker:

```bash
docker compose run --rm cli-app sh -c "go test ./internal/auth/... -v"
```

### Test Coverage

| Package        | Tests                                                      |
|----------------|------------------------------------------------------------|
| `auth`         | Register (success, duplicate, empty username, weak password) |
| `auth`         | Login (success, wrong password, user not found)            |
| `auth`         | Lockout after max failed attempts                          |
| `auth`         | WhoAmI (returns session expiry, invalid session)           |
| `auth`         | Password validation (table-driven)                         |
| `auth` (totp)  | GenerateTOTPKey (success, already enabled)                 |
| `auth` (totp)  | ConfirmAndSaveTOTP (success, wrong code)                   |
| `auth` (totp)  | DisableTOTP (success, not enabled, wrong code)             |
| `auth` (totp)  | VerifyTOTP (valid code, invalid code)                      |

---

## Project Structure

```
cli-login-system/
├── cmd/
│   └── main.go                  # Entry point — wires DB, auth, CLI
├── internal/
│   ├── auth/
│   │   ├── auth.go              # Register, Login, Logout, WhoAmI
│   │   ├── auth_test.go         # Unit tests for auth
│   │   ├── totp.go              # TOTP key generation, enrollment, disable
│   │   └── totp_test.go         # Unit tests for TOTP
│   ├── cli/
│   │   └── cli.go               # Interactive CLI (readline, commands)
│   ├── db/
│   │   ├── db.go                # DB init, pragmas
│   │   └── schema.sql           # DDL (embedded via go:embed)
│   └── models/
│       └── user.go              # User and Session structs
├── Dockerfile                   # Multi-stage build (golang:alpine → alpine)
├── docker-compose.yml           # Service + named volume definition
├── go.mod / go.sum              # Go module definition
├── .gitignore
└── README.md
```

---

## Troubleshooting

**Q: The container exits immediately.**
A: Make sure you run with `docker compose run --rm cli-app` (not `up`). The `up`
command detaches by default, and the CLI needs an interactive terminal.

**Q: My session keeps expiring.**
A: The default is 30 minutes. Override with `-e SESSION_TIMEOUT_MINUTES=120`.

**Q: I forgot my password.**
A: There is no password reset by design (no email). Recreate your account or
inspect the DB directly:
```bash
docker compose run --rm cli-app sh -c "sqlite3 /data/cli_login.db"
```

**Q: The QR code doesn't display correctly.**
A: This is a terminal font issue. Use the manual secret key instead — it's shown
below the QR code and can be typed directly into Google Authenticator.

**Q: Build fails with `cgo: C compiler not found`.**
A: The Dockerfile installs `gcc` and `musl-dev` automatically. If building
locally on Windows, you need [MSYS2](https://www.msys2.org/) with `mingw-w64-gcc`.
Using Docker is the recommended approach.
