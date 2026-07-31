package auth

import (
	"testing"
	"github.com/pquerna/otp/totp"
	"time"
)

func TestEnableTOTP(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	authService := NewAuthService(db)

	authService.Register("totpuser", "password123")
	sessionID, _ := authService.Login("totpuser", "password123", "")

	msg, err := authService.EnableTOTP(sessionID)
	if err != nil {
		t.Fatalf("Failed to enable TOTP: %v", err)
	}

	if msg == "" {
		t.Errorf("Expected non-empty return message containing secret")
	}

	user, _ := authService.WhoAmI(sessionID)
	if !user.TOTPEnabled {
		t.Errorf("Expected TOTPEnabled to be true, got false")
	}

	// Try enabling again, should fail
	_, err = authService.EnableTOTP(sessionID)
	if err == nil {
		t.Errorf("Expected error when enabling TOTP a second time")
	}
}

func TestDisableTOTP(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	authService := NewAuthService(db)

	authService.Register("totpuser", "password123")
	sessionID, _ := authService.Login("totpuser", "password123", "")

	// Trying to disable when not enabled
	err := authService.DisableTOTP(sessionID)
	if err == nil {
		t.Errorf("Expected error when disabling TOTP if not enabled")
	}

	authService.EnableTOTP(sessionID)
	
	// Valid disable
	err = authService.DisableTOTP(sessionID)
	if err != nil {
		t.Errorf("Expected no error when disabling TOTP, got: %v", err)
	}

	user, _ := authService.WhoAmI(sessionID)
	if user.TOTPEnabled {
		t.Errorf("Expected TOTPEnabled to be false, got true")
	}
}

func TestVerifyTOTP(t *testing.T) {
	// Generate a temporary secret
	key, _ := totp.Generate(totp.GenerateOpts{
		Issuer:      "Test",
		AccountName: "test",
	})

	// Get a valid code for current time
	code, _ := totp.GenerateCode(key.Secret(), time.Now())

	if !VerifyTOTP(key.Secret(), code) {
		t.Errorf("Expected VerifyTOTP to return true for valid code")
	}

	if VerifyTOTP(key.Secret(), "000000") {
		t.Errorf("Expected VerifyTOTP to return false for invalid code")
	}
}
