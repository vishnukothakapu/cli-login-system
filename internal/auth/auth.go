package auth

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/vishnukothakapu/cli-login-system/internal/models"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrUserNotFound    = errors.New("user not found")
	ErrInvalidPassword = errors.New("invalid password")
	ErrAccountLocked   = errors.New("account is locked")
	ErrSessionExpired  = errors.New("session expired or invalid")
	ErrUserExists      = errors.New("username already exists")
)

const (
	MaxFailedAttempts = 5
	LockoutDuration   = 15 * time.Minute
	SessionDuration   = 30 * time.Minute
)

type AuthService struct {
	db *sql.DB
}

func NewAuthService(db *sql.DB) *AuthService {
	return &AuthService{db: db}
}

func (s *AuthService) Register(username, password string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return err
	}

	_, err = s.db.Exec("INSERT INTO users (username, password_hash) VALUES (?, ?)", username, string(hash))
	if err != nil {
		// Assuming sqlite3 constraint error
		return ErrUserExists
	}
	return nil
}

func (s *AuthService) Login(username, password, totpCode string) (string, error) {
	var user models.User
	var lockedUntil sql.NullTime
	var totpSecret sql.NullString

	err := s.db.QueryRow("SELECT id, password_hash, totp_enabled, totp_secret, failed_attempts, locked_until FROM users WHERE username = ?", username).
		Scan(&user.ID, &user.PasswordHash, &user.TOTPEnabled, &totpSecret, &user.FailedAttempts, &lockedUntil)
	
	user.TOTPSecret = totpSecret.String

	if err == sql.ErrNoRows {
		return "", ErrUserNotFound
	} else if err != nil {
		return "", err
	}

	if lockedUntil.Valid && time.Now().Before(lockedUntil.Time) {
		return "", fmt.Errorf("%w until %s", ErrAccountLocked, lockedUntil.Time.Format(time.RFC3339))
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		s.incrementFailedAttempts(user.ID, user.FailedAttempts)
		return "", ErrInvalidPassword
	}

	if user.TOTPEnabled {
		if totpCode == "" {
			return "", errors.New("TOTP code required")
		}
		if !VerifyTOTP(user.TOTPSecret, totpCode) {
			s.incrementFailedAttempts(user.ID, user.FailedAttempts)
			return "", errors.New("invalid TOTP code")
		}
	}

	// Reset failed attempts
	if user.FailedAttempts > 0 {
		s.db.Exec("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", user.ID)
	}

	// Create session
	sessionID, err := generateSessionID()
	if err != nil {
		return "", err
	}

	expiresAt := time.Now().Add(SessionDuration)
	_, err = s.db.Exec("INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, ?)", sessionID, user.ID, expiresAt)
	if err != nil {
		return "", err
	}

	s.db.Exec("UPDATE users SET last_login = ? WHERE id = ?", time.Now(), user.ID)

	return sessionID, nil
}

func (s *AuthService) incrementFailedAttempts(userID int, currentAttempts int) {
	newAttempts := currentAttempts + 1
	if newAttempts >= MaxFailedAttempts {
		lockedUntil := time.Now().Add(LockoutDuration)
		s.db.Exec("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?", newAttempts, lockedUntil, userID)
	} else {
		s.db.Exec("UPDATE users SET failed_attempts = ? WHERE id = ?", newAttempts, userID)
	}
}

func (s *AuthService) Logout(sessionID string) error {
	_, err := s.db.Exec("DELETE FROM sessions WHERE id = ?", sessionID)
	return err
}

func (s *AuthService) WhoAmI(sessionID string) (*models.User, error) {
	var user models.User
	var expiresAt time.Time
	var lastLogin sql.NullTime

	err := s.db.QueryRow("SELECT u.id, u.username, u.totp_enabled, u.created_at, u.last_login, s.expires_at FROM sessions s JOIN users u ON s.user_id = u.id WHERE s.id = ?", sessionID).Scan(&user.ID, &user.Username, &user.TOTPEnabled, &user.CreatedAt, &lastLogin, &expiresAt)

	if err == sql.ErrNoRows {
		return nil, ErrSessionExpired
	} else if err != nil {
		return nil, err
	}

	if time.Now().After(expiresAt) {
		s.Logout(sessionID)
		return nil, ErrSessionExpired
	}

	if lastLogin.Valid {
		user.LastLogin = &lastLogin.Time
	}

	return &user, nil
}

func generateSessionID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
