package auth

import (
	"fmt"
	"os"

	"github.com/mdp/qrterminal/v3"
	"github.com/pquerna/otp/totp"
)

func (s *AuthService) EnableTOTP(sessionID string) (string, error) {
	user, err := s.WhoAmI(sessionID)
	if err != nil {
		return "", err
	}

	if user.TOTPEnabled {
		return "", fmt.Errorf("TOTP is already enabled for this user")
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Osto CLI Login",
		AccountName: user.Username,
	})
	if err != nil {
		return "", err
	}

	_, err = s.db.Exec("UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?", key.Secret(), user.ID)
	if err != nil {
		return "", err
	}

	// Generate ASCII QR code
	config := qrterminal.Config{
		Level:     qrterminal.M,
		Writer:    os.Stdout,
		BlackChar: qrterminal.BLACK,
		WhiteChar: qrterminal.WHITE,
		QuietZone: 1,
	}
	fmt.Println("\nScan this QR code with Google Authenticator or similar app:")
	qrterminal.GenerateWithConfig(key.URL(), config)

	return fmt.Sprintf("\nOr enter this secret manually: %s\n", key.Secret()), nil
}

func (s *AuthService) DisableTOTP(sessionID string) error {
	user, err := s.WhoAmI(sessionID)
	if err != nil {
		return err
	}

	if !user.TOTPEnabled {
		return fmt.Errorf("TOTP is not enabled")
	}

	_, err = s.db.Exec("UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?", user.ID)
	return err
}

func VerifyTOTP(secret, code string) bool {
	return totp.Validate(code, secret)
}
