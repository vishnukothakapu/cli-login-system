package auth

import (
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// VerifyTOTP tests

func TestVerifyTOTP_ValidCode(t *testing.T) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Test",
		AccountName: "testuser",
	})
	if err != nil {
		t.Fatalf("failed to generate TOTP key: %v", err)
	}

	code, err := totp.GenerateCode(key.Secret(), time.Now())
	if err != nil {
		t.Fatalf("failed to generate TOTP code: %v", err)
	}

	if !VerifyTOTP(key.Secret(), code) {
		t.Error("expected VerifyTOTP to return true for a valid code")
	}
}

func TestVerifyTOTP_InvalidCode(t *testing.T) {
	key, _ := totp.Generate(totp.GenerateOpts{
		Issuer:      "Test",
		AccountName: "testuser",
	})

	if VerifyTOTP(key.Secret(), "000000") {
		t.Error("expected VerifyTOTP to return false for an obviously wrong code")
	}
}

// ── GenerateTOTPKey tests ────────────────────────────────────────────────────

func TestGenerateTOTPKey_Success(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	svc.Register("totpuser", "securepass123")
	sessionID, _ := svc.Login("totpuser", "securepass123", "")

	key, err := svc.GenerateTOTPKey(sessionID)
	if err != nil {
		t.Fatalf("GenerateTOTPKey failed: %v", err)
	}
	if key == nil || key.Secret() == "" {
		t.Error("expected a non-empty TOTP key")
	}

	// Verify the user's 2FA is NOT yet enabled (two-step flow)
	user, _ := svc.WhoAmI(sessionID)
	if user.TOTPEnabled {
		t.Error("expected TOTPEnabled to be false before ConfirmAndSaveTOTP")
	}
}

func TestGenerateTOTPKey_AlreadyEnabled(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	svc.Register("totpuser", "securepass123")
	sessionID, _ := svc.Login("totpuser", "securepass123", "")

	key, _ := svc.GenerateTOTPKey(sessionID)
	code, _ := totp.GenerateCode(key.Secret(), time.Now())
	svc.ConfirmAndSaveTOTP(sessionID, key.Secret(), code)

	// Second attempt should fail
	_, err := svc.GenerateTOTPKey(sessionID)
	if err == nil {
		t.Error("expected error when TOTP is already enabled")
	}
}

// ── ConfirmAndSaveTOTP tests ─────────────────────────────────────────────────

func TestConfirmAndSaveTOTP_Success(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	svc.Register("totpuser", "securepass123")
	sessionID, _ := svc.Login("totpuser", "securepass123", "")

	key, _ := svc.GenerateTOTPKey(sessionID)
	code, _ := totp.GenerateCode(key.Secret(), time.Now())

	if err := svc.ConfirmAndSaveTOTP(sessionID, key.Secret(), code); err != nil {
		t.Fatalf("ConfirmAndSaveTOTP failed: %v", err)
	}

	user, _ := svc.WhoAmI(sessionID)
	if !user.TOTPEnabled {
		t.Error("expected TOTPEnabled to be true after ConfirmAndSaveTOTP")
	}
}

func TestConfirmAndSaveTOTP_WrongCode(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	svc.Register("totpuser", "securepass123")
	sessionID, _ := svc.Login("totpuser", "securepass123", "")

	key, _ := svc.GenerateTOTPKey(sessionID)
	err := svc.ConfirmAndSaveTOTP(sessionID, key.Secret(), "000000")
	if err == nil {
		t.Error("expected error when confirmation code is wrong")
	}
}

// ── DisableTOTP tests ────────────────────────────────────────────────────────

func TestDisableTOTP_Success(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	svc.Register("totpuser", "securepass123")
	sessionID, _ := svc.Login("totpuser", "securepass123", "")

	key, _ := svc.GenerateTOTPKey(sessionID)
	code, _ := totp.GenerateCode(key.Secret(), time.Now())
	svc.ConfirmAndSaveTOTP(sessionID, key.Secret(), code)

	// Generate a fresh code for disabling
	disableCode, _ := totp.GenerateCode(key.Secret(), time.Now())
	if err := svc.DisableTOTP(sessionID, disableCode); err != nil {
		t.Fatalf("DisableTOTP failed: %v", err)
	}

	user, _ := svc.WhoAmI(sessionID)
	if user.TOTPEnabled {
		t.Error("expected TOTPEnabled to be false after DisableTOTP")
	}
}

func TestDisableTOTP_NotEnabled(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	svc.Register("totpuser", "securepass123")
	sessionID, _ := svc.Login("totpuser", "securepass123", "")

	if err := svc.DisableTOTP(sessionID, "123456"); err == nil {
		t.Error("expected error when disabling TOTP that was never enabled")
	}
}

func TestDisableTOTP_WrongCode(t *testing.T) {
	db := setupTestDB(t)
	defer db.Close()
	svc := NewAuthService(db)

	svc.Register("totpuser", "securepass123")
	sessionID, _ := svc.Login("totpuser", "securepass123", "")

	key, _ := svc.GenerateTOTPKey(sessionID)
	code, _ := totp.GenerateCode(key.Secret(), time.Now())
	svc.ConfirmAndSaveTOTP(sessionID, key.Secret(), code)

	// Wrong code — should be rejected
	if err := svc.DisableTOTP(sessionID, "000000"); err == nil {
		t.Error("expected error when DisableTOTP called with wrong code")
	}
}
