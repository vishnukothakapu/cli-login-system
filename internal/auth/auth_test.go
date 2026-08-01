package auth

import (
	"database/sql"
	"errors"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

// setupTestDB creates an in-memory SQLite database and applies the schema.
func setupTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", ":memory:?_foreign_keys=on")
	if err != nil {
		t.Fatalf("failed to open test database: %v", err)
	}

	schema := `
	CREATE TABLE users (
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
	CREATE TABLE sessions (
		id         TEXT     PRIMARY KEY,
		user_id    INTEGER  NOT NULL,
		expires_at DATETIME NOT NULL,
		FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
	);`

	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("failed to create test schema: %v", err)
	}

	return db
}

// ── Registration tests ───────────────────────────────────────────────────────

func TestRegister_Success(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	if err := svc.Register("alice", "securepass123"); err != nil {
		t.Errorf("expected nil error, got %v", err)
	}
}

func TestRegister_DuplicateUsername(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	svc.Register("alice", "securepass123")
	err := svc.Register("alice", "differentpass")
	if !errors.Is(err, ErrUserExists) {
		t.Errorf("expected ErrUserExists, got %v", err)
	}
}

func TestRegister_EmptyUsername(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	if err := svc.Register("", "securepass123"); !errors.Is(err, ErrEmptyUsername) {
		t.Errorf("expected ErrEmptyUsername, got %v", err)
	}
}

func TestRegister_WeakPassword(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	if err := svc.Register("bob", "short"); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("expected ErrWeakPassword, got %v", err)
	}
}

// ── Login tests ──────────────────────────────────────────────────────────────

func TestLogin_Success(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	svc.Register("alice", "securepass123")

	sessionID, err := svc.Login("alice", "securepass123", "")
	if err != nil {
		t.Errorf("expected successful login, got: %v", err)
	}
	if sessionID == "" {
		t.Error("expected non-empty session ID")
	}
}

func TestLogin_WrongPassword(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	svc.Register("alice", "securepass123")

	_, err := svc.Login("alice", "wrongpassword", "")
	if !errors.Is(err, ErrInvalidPassword) {
		t.Errorf("expected ErrInvalidPassword, got %v", err)
	}
}

func TestLogin_UserNotFound(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	_, err := svc.Login("nobody", "password", "")
	if !errors.Is(err, ErrUserNotFound) {
		t.Errorf("expected ErrUserNotFound, got %v", err)
	}
}

// ── Lockout tests ────────────────────────────────────────────────────────────

func TestLockout_AfterMaxAttempts(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	svc.Register("lockuser", "securepass123")

	// Exhaust all attempts
	for i := 0; i < MaxFailedAttempts; i++ {
		_, err := svc.Login("lockuser", "wrongpassword", "")
		if !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("expected ErrInvalidPassword on attempt %d, got %v", i+1, err)
		}
	}

	// Next attempt — even with correct password — should be locked
	_, err := svc.Login("lockuser", "securepass123", "")
	if !errors.Is(err, ErrAccountLocked) {
		t.Errorf("expected ErrAccountLocked, got %v", err)
	}
}

// ── WhoAmI tests ─────────────────────────────────────────────────────────────

func TestWhoAmI_ReturnsSessionExpiry(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	svc.Register("alice", "securepass123")
	sessionID, _ := svc.Login("alice", "securepass123", "")

	user, err := svc.WhoAmI(sessionID)
	if err != nil {
		t.Fatalf("WhoAmI failed: %v", err)
	}
	if user.SessionExpiresAt == nil {
		t.Error("expected SessionExpiresAt to be populated, got nil")
	}
	if user.Username != "alice" {
		t.Errorf("expected username 'alice', got '%s'", user.Username)
	}
}

func TestWhoAmI_InvalidSession(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	_, err := svc.WhoAmI("nonexistent-session-id")
	if !errors.Is(err, ErrSessionExpired) {
		t.Errorf("expected ErrSessionExpired, got %v", err)
	}
}

// ── Password validation tests ────────────────────────────────────────────────

func TestValidatePassword(t *testing.T) {
	tests := []struct {
		password string
		wantErr  bool
	}{
		{"short", true},
		{"        ", true},   // spaces only
		{"validpass", false},
		{"12345678", false},
	}

	for _, tt := range tests {
		err := ValidatePassword(tt.password)
		if (err != nil) != tt.wantErr {
			t.Errorf("ValidatePassword(%q) error = %v, wantErr = %v", tt.password, err, tt.wantErr)
		}
	}
}
