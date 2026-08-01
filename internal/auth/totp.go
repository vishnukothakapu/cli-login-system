package auth

import (
	"fmt"
	"os"

	"github.com/mdp/qrterminal/v3"
	gototp "github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// GenerateTOTPKey creates a new TOTP secret for the user but does NOT save it
// to the database yet. The caller must verify a code from the user's
// authenticator app with ConfirmAndSaveTOTP before the secret is persisted.
// This prevents locking users out with an incorrectly configured app.
func (s *AuthService) GenerateTOTPKey(sessionID string) (*gototp.Key, error) {
	user, err := s.WhoAmI(sessionID)
	if err != nil {
		return nil, err
	}

	if user.TOTPEnabled {
		return nil, fmt.Errorf("2FA is already enabled for this account")
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Osto CLI Login",
		AccountName: user.Username,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to generate TOTP key: %w", err)
	}

	return key, nil
}

// PrintQRCode renders the TOTP provisioning URL as an ASCII QR code in the
// terminal so the user can scan it with Google Authenticator or similar.
func PrintQRCode(key *gototp.Key) {
	config := qrterminal.Config{
		Level:     qrterminal.M,
		Writer:    os.Stdout,
		BlackChar: qrterminal.BLACK,
		WhiteChar: qrterminal.WHITE,
		QuietZone: 1,
	}
	fmt.Println("\nScan this QR code with Google Authenticator or a compatible app:")
	qrterminal.GenerateWithConfig(key.URL(), config)
	fmt.Printf("Or enter this secret manually: %s\n\n", key.Secret())
}

// ConfirmAndSaveTOTP verifies that the provided TOTP code is valid for the
// given secret, then saves the secret to the database and enables 2FA.
// This two-step flow ensures users have their app correctly configured before
// the feature is activated.
func (s *AuthService) ConfirmAndSaveTOTP(sessionID, secret, code string) error {
	if !VerifyTOTP(secret, code) {
		return fmt.Errorf("incorrect verification code — please try again")
	}

	user, err := s.WhoAmI(sessionID)
	if err != nil {
		return err
	}

	_, err = s.db.Exec(
		"UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?",
		secret, user.ID,
	)
	if err != nil {
		return fmt.Errorf("failed to save TOTP secret: %w", err)
	}
	return nil
}

// DisableTOTP disables 2FA after verifying the user's current TOTP code.
// Requiring the current code prevents an attacker with physical access from
// silently disabling 2FA.
func (s *AuthService) DisableTOTP(sessionID, totpCode string) error {
	user, err := s.WhoAmI(sessionID)
	if err != nil {
		return err
	}

	if !user.TOTPEnabled {
		return fmt.Errorf("2FA is not currently enabled on this account")
	}

	// Re-fetch the secret (WhoAmI doesn't expose it for security)
	var secret string
	err = s.db.QueryRow("SELECT totp_secret FROM users WHERE id = ?", user.ID).Scan(&secret)
	if err != nil {
		return fmt.Errorf("failed to retrieve TOTP secret: %w", err)
	}

	if !VerifyTOTP(secret, totpCode) {
		return fmt.Errorf("incorrect TOTP code — 2FA not disabled")
	}

	_, err = s.db.Exec(
		"UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?",
		user.ID,
	)
	if err != nil {
		return fmt.Errorf("failed to disable 2FA: %w", err)
	}
	return nil
}

// VerifyTOTP validates a 6-digit TOTP code against the given base32 secret.
func VerifyTOTP(secret, code string) bool {
	return totp.Validate(code, secret)
}
