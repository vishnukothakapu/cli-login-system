# Osto CLI Login System

A secure command-line login system with optional TOTP-based 2FA (Google Authenticator), session management, and account lockouts.
Built in Go, uses SQLite for persistence, and runs fully containerized via Docker.

## Requirements

- Docker
- Docker Compose

## Quick Start

1. **Build and start the container:**
   `bash
   docker-compose build
   docker-compose up -d
   `

2. **Access the interactive CLI:**
   `bash
   docker exec -it osto-cli-login /app/cli-login-app
   `
   *(Alternatively, you can just run docker-compose run --rm cli-app for a temporary container attached to the same DB volume).*

## Features & Commands

### Before Login
- egister: Create a new user account.
- login: Authenticate with username and password (and TOTP code if enabled).
- help: Show available commands.
- exit: Quit the application.

### After Login
- whoami: Display current user details (username, registration date, MFA status, last login).
- enable-2fa: Enable TOTP-based MFA. Displays a QR code in the terminal to scan with Google Authenticator.
- disable-2fa: Disable MFA.
- logout: End the current session.
- help: Show available commands.
- exit: Quit the application.

## Security Details
- **Passwords**: Hashed using crypt (cost 12).
- **Lockout**: 5 failed login attempts will lock the account for 15 minutes.
- **Sessions**: Secure 256-bit session IDs. Inactive sessions expire automatically.
- **2FA**: RFC 6238 compliant TOTP using github.com/pquerna/otp.

## Database Persistence
The SQLite database is stored at /data/cli_login.db inside the container and is persisted to the host using a Docker named volume (sqlite_data). This ensures user accounts and sessions survive container restarts.
