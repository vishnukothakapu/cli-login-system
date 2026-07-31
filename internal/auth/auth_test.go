package auth

import (
	"errors" // needed for errors.Is
	"database/sql"
	"testing"
	

	_ "github.com/mattn/go-sqlite3"
)

func setupTestDB(t *testing.T) *sql.DB {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatalf("Failed to open test database: %v", err)
	}

	schema := "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, totp_secret TEXT, totp_enabled INTEGER DEFAULT 0, failed_attempts INTEGER DEFAULT 0, locked_until DATETIME, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, last_login DATETIME); CREATE TABLE sessions (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at DATETIME NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id));"

	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("Failed to execute test schema: %v", err)
	}

	return db
}

func TestRegister(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	authService := NewAuthService(db)

	err := authService.Register("testuser", "password123")
	if err != nil {
		t.Errorf("Expected nil error, got %v", err)
	}

	// Test duplicate registration
	err = authService.Register("testuser", "password456")
	if err != ErrUserExists {
		t.Errorf("Expected ErrUserExists, got %v", err)
	}
}

func TestLogin(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	authService := NewAuthService(db)

	authService.Register("testuser", "password123")

	// Successful login
	sessionID, err := authService.Login("testuser", "password123", "")
	if err != nil {
		t.Errorf("Expected successful login, got error: %v", err)
	}
	if sessionID == "" {
		t.Errorf("Expected non-empty session ID")
	}

	// Failed login - wrong password
	_, err = authService.Login("testuser", "wrongpassword", "")
	if err != ErrInvalidPassword {
		t.Errorf("Expected ErrInvalidPassword, got %v", err)
	}
}

func TestLockout(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	authService := NewAuthService(db)

	authService.Register("lockuser", "password123")

	for i := 0; i < MaxFailedAttempts; i++ {
		_, err := authService.Login("lockuser", "wrongpassword", "")
		if err != ErrInvalidPassword {
			t.Fatalf("Expected ErrInvalidPassword on attempt %d, got %v", i+1, err)
		}
	}

	// Next attempt should return locked out error
	_, err := authService.Login("lockuser", "password123", "")
	if !errors.Is(err, ErrAccountLocked) {
		t.Errorf("Expected ErrAccountLocked, got %v", err)
	}
}
