package models

import "time"

// User holds all data for a registered account.
type User struct {
	ID               int
	Username         string
	PasswordHash     string
	TOTPSecret       string
	TOTPEnabled      bool
	FailedAttempts   int
	LockedUntil      *time.Time
	CreatedAt        time.Time
	LastLogin        *time.Time
	// SessionExpiresAt is populated by WhoAmI — nil when not in a session context.
	SessionExpiresAt *time.Time
}

// Session represents an active login session.
type Session struct {
	ID        string
	UserID    int
	ExpiresAt time.Time
}
