package auth

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/vishnukothakapu/cli-login-system/internal/models"
	"golang.org/x/crypto/bcrypt"
)

// Sentinel errors for clean error handling at the CLI layer.
var (
	ErrUserNotFound    = errors.New("user not found")
	ErrInvalidPassword = errors.New("invalid password")
	ErrAccountLocked   = errors.New("account is locked")
	ErrSessionExpired  = errors.New("session expired or invalid")
	ErrUserExists      = errors.New("username already exists")
	ErrWeakPassword    = errors.New("password must be at least 8 characters")
	ErrEmptyUsername   = errors.New("username cannot be empty")
)

const (
	MaxFailedAttempts    = 5
	LockoutDuration      = 15 * time.Minute
	defaultSessionMinutes = 30
)

// sessionDuration reads SESSION_TIMEOUT_MINUTES env var; defaults to 30 minutes.
func sessionDuration() time.Duration {
	if v := os.Getenv("SESSION_TIMEOUT_MINUTES"); v != "" {
		if mins, err := strconv.Atoi(v); err == nil && mins > 0 {
			return time.Duration(mins) * time.Minute
		}
	}
	return defaultSessionMinutes * time.Minute
}

// AuthService provides all authentication operations.
type AuthService struct {
	db *sql.DB
}

// NewAuthService constructs an AuthService backed by the given database.
func NewAuthService(db *sql.DB) *AuthService {
	return &AuthService{db: db}
}

// ValidatePassword enforces minimum password requirements.
func ValidatePassword(password string) error {
	if len(strings.TrimSpace(password)) < 8 {
		return ErrWeakPassword
	}
	return nil
}

// Register creates a new user account with a bcrypt-hashed password.
// Returns ErrUserExists if the username is already taken.
func (s *AuthService) Register(username, password string) error {
	if strings.TrimSpace(username) == "" {
		return ErrEmptyUsername
	}
	if err := ValidatePassword(password); err != nil {
		return err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	_, err = s.db.Exec(
		"INSERT INTO users (username, password_hash) VALUES (?, ?)",
		strings.TrimSpace(username), string(hash),
	)
	if err != nil {
		// SQLite UNIQUE constraint violation → duplicate username
		return ErrUserExists
	}
	return nil
}

// Login authenticates a user by username + password, then TOTP (if enabled).
// Returns a new session ID on success.
func (s *AuthService) Login(username, password, totpCode string) (string, error) {
	var user models.User
	var lockedUntil sql.NullTime
	var totpSecret sql.NullString

	err := s.db.QueryRow(
		`SELECT id, password_hash, totp_enabled, totp_secret, failed_attempts, locked_until
		 FROM users WHERE username = ?`,
		username,
	).Scan(&user.ID, &user.PasswordHash, &user.TOTPEnabled, &totpSecret,
		&user.FailedAttempts, &lockedUntil)

	user.TOTPSecret = totpSecret.String

	if err == sql.ErrNoRows {
		return "", ErrUserNotFound
	} else if err != nil {
		return "", fmt.Errorf("database error: %w", err)
	}

	// Check account lockout
	if lockedUntil.Valid && time.Now().Before(lockedUntil.Time) {
		remaining := time.Until(lockedUntil.Time).Round(time.Second)
		return "", fmt.Errorf("%w until %s (%.0f seconds remaining)",
			ErrAccountLocked, lockedUntil.Time.Format("15:04:05"), remaining.Seconds())
	}

	// Verify password
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		s.incrementFailedAttempts(user.ID, user.FailedAttempts)
		return "", ErrInvalidPassword
	}

	// Verify TOTP if enabled
	if user.TOTPEnabled {
		if totpCode == "" {
			return "", errors.New("TOTP code required — open your authenticator app")
		}
		if !VerifyTOTP(user.TOTPSecret, totpCode) {
			s.incrementFailedAttempts(user.ID, user.FailedAttempts)
			return "", errors.New("invalid TOTP code")
		}
	}

	// Successful auth — reset failed attempts
	if user.FailedAttempts > 0 {
		s.db.Exec("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", user.ID)
	}

	// Create a new session
	sessionID, err := generateSessionID()
	if err != nil {
		return "", fmt.Errorf("failed to generate session: %w", err)
	}

	expiresAt := time.Now().Add(sessionDuration())
	_, err = s.db.Exec(
		"INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, ?)",
		sessionID, user.ID, expiresAt,
	)
	if err != nil {
		return "", fmt.Errorf("failed to create session: %w", err)
	}

	// Record last login timestamp
	s.db.Exec("UPDATE users SET last_login = ? WHERE id = ?", time.Now(), user.ID)

	return sessionID, nil
}

// incrementFailedAttempts bumps the failure counter and locks the account
// if MaxFailedAttempts is reached.
func (s *AuthService) incrementFailedAttempts(userID, currentAttempts int) {
	newAttempts := currentAttempts + 1
	if newAttempts >= MaxFailedAttempts {
		lockedUntil := time.Now().Add(LockoutDuration)
		s.db.Exec(
			"UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
			newAttempts, lockedUntil, userID,
		)
	} else {
		s.db.Exec("UPDATE users SET failed_attempts = ? WHERE id = ?", newAttempts, userID)
	}
}

// Logout deletes the session from the database, immediately invalidating it.
func (s *AuthService) Logout(sessionID string) error {
	_, err := s.db.Exec("DELETE FROM sessions WHERE id = ?", sessionID)
	return err
}

// WhoAmI returns the user profile associated with sessionID, including the
// session expiry time. Returns ErrSessionExpired if the session is missing or
// has timed out.
func (s *AuthService) WhoAmI(sessionID string) (*models.User, error) {
	var user models.User
	var expiresAt time.Time
	var lastLogin sql.NullTime

	err := s.db.QueryRow(
		`SELECT u.id, u.username, u.totp_enabled, u.created_at, u.last_login, s.expires_at
		 FROM sessions s
		 JOIN users u ON s.user_id = u.id
		 WHERE s.id = ?`,
		sessionID,
	).Scan(&user.ID, &user.Username, &user.TOTPEnabled, &user.CreatedAt, &lastLogin, &expiresAt)

	if err == sql.ErrNoRows {
		return nil, ErrSessionExpired
	} else if err != nil {
		return nil, fmt.Errorf("database error: %w", err)
	}

	// Enforce expiry — delete expired sessions on access
	if time.Now().After(expiresAt) {
		s.Logout(sessionID)
		return nil, ErrSessionExpired
	}

	// Populate optional fields
	if lastLogin.Valid {
		user.LastLogin = &lastLogin.Time
	}
	user.SessionExpiresAt = &expiresAt

	return &user, nil
}

// generateSessionID creates a cryptographically random 256-bit session token.
func generateSessionID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
