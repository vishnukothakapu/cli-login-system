package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/chzyer/readline"
	"github.com/vishnukothakapu/cli-login-system/internal/auth"
)

// CLI holds the application state for the interactive prompt.
type CLI struct {
	authService *auth.AuthService
	rl          *readline.Instance
	sessionID   string
}

// NewCLI constructs a CLI instance with readline support (history + tab-completion).
func NewCLI(authService *auth.AuthService) (*CLI, error) {
	// Store history in the OS temp directory — works on both Linux and Windows.
	historyFile := filepath.Join(os.TempDir(), "cli_login_history.tmp")

	completer := preLoginCompleter()

	rl, err := readline.NewEx(&readline.Config{
		Prompt:          "❯ ",
		HistoryFile:     historyFile,
		AutoComplete:    completer,
		InterruptPrompt: "^C",
		EOFPrompt:       "exit",
	})
	if err != nil {
		return nil, fmt.Errorf("failed to initialize readline: %w", err)
	}

	return &CLI{
		authService: authService,
		rl:          rl,
	}, nil
}

// Run is the main event loop. It reads commands and dispatches to handlers.
func (c *CLI) Run() {
	defer c.rl.Close()

	printBanner()
	fmt.Println("Type 'help' to see available commands.")
	fmt.Println()

	for {
		// Session guard: switch state if session expired externally
		if c.sessionID != "" {
			if _, err := c.authService.WhoAmI(c.sessionID); err != nil {
				printWarning("Session expired. Please log in again.")
				c.sessionID = ""
			}
		}

		if c.sessionID == "" {
			c.setPreLoginPrompt()
		} else {
			c.setPostLoginPrompt()
		}

		line, err := c.rl.Readline()
		if err == readline.ErrInterrupt {
			if len(line) == 0 {
				break
			}
			continue
		} else if err == io.EOF {
			break
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		command := strings.ToLower(strings.Fields(line)[0])

		if c.sessionID == "" {
			c.handlePreLoginCommand(command)
		} else {
			c.handlePostLoginCommand(command)
		}
	}

	fmt.Println("\nGoodbye!")
}

// ── Prompt helpers ──────────────────────────────────────────────────────────

func preLoginCompleter() readline.AutoCompleter {
	return readline.NewPrefixCompleter(
		readline.PcItem("register"),
		readline.PcItem("login"),
		readline.PcItem("help"),
		readline.PcItem("exit"),
	)
}

func postLoginCompleter() readline.AutoCompleter {
	return readline.NewPrefixCompleter(
		readline.PcItem("whoami"),
		readline.PcItem("enable-2fa"),
		readline.PcItem("disable-2fa"),
		readline.PcItem("logout"),
		readline.PcItem("help"),
		readline.PcItem("exit"),
	)
}

func (c *CLI) setPreLoginPrompt() {
	c.rl.SetPrompt("❯ ")
	c.rl.Config.AutoComplete = preLoginCompleter()
}

func (c *CLI) setPostLoginPrompt() {
	user, err := c.authService.WhoAmI(c.sessionID)
	prompt := "[user]❯ "
	if err == nil {
		prompt = fmt.Sprintf("[%s]❯ ", user.Username)
	}
	c.rl.SetPrompt(prompt)
	c.rl.Config.AutoComplete = postLoginCompleter()
}

// readPassword reads a masked password input using a fresh readline instance.
func (c *CLI) readPassword(prompt string) (string, error) {
	cfg := c.rl.Config.Clone()
	cfg.Prompt = prompt
	cfg.EnableMask = true
	cfg.MaskRune = '*'

	rlPass, err := readline.NewEx(cfg)
	if err != nil {
		return "", err
	}
	defer rlPass.Close()

	pass, err := rlPass.Readline()
	return strings.TrimSpace(pass), err
}

// readLine reads a plain (unmasked) line with a custom prompt.
func (c *CLI) readLine(prompt string) (string, error) {
	c.rl.SetPrompt(prompt)
	line, err := c.rl.Readline()
	return strings.TrimSpace(line), err
}

// ── Pre-login command handlers ───────────────────────────────────────────────

func (c *CLI) handlePreLoginCommand(command string) {
	switch command {
	case "register":
		c.cmdRegister()
	case "login":
		c.cmdLogin()
	case "help":
		c.printPreLoginHelp()
	case "exit":
		fmt.Println("Goodbye!")
		os.Exit(0)
	default:
		printError(fmt.Sprintf("Unknown command '%s'. Type 'help' for available commands.", command))
	}
}

func (c *CLI) cmdRegister() {
	fmt.Println()
	username, err := c.readLine("  Username: ")
	if err != nil {
		return
	}

	password, err := c.readPassword("  Password: ")
	if err != nil {
		return
	}

	if err := c.authService.Register(username, password); err != nil {
		printError(err.Error())
		return
	}
	printSuccess("Registration successful! You can now log in.")
	fmt.Println()
}

func (c *CLI) cmdLogin() {
	fmt.Println()
	username, err := c.readLine("  Username: ")
	if err != nil {
		return
	}

	password, err := c.readPassword("  Password: ")
	if err != nil {
		return
	}

	// Prompt for TOTP — the user can leave it blank if 2FA is not enabled.
	totpCode, err := c.readLine("  TOTP Code (press Enter to skip): ")
	if err != nil {
		return
	}

	sessionID, err := c.authService.Login(username, password, totpCode)
	if err != nil {
		printError(err.Error())
		return
	}

	c.sessionID = sessionID
	fmt.Println()
	printSuccess("Login successful!")
	// Auto-display user details after login as required by the spec.
	c.cmdWhoAmI()
}

// ── Post-login command handlers ──────────────────────────────────────────────

func (c *CLI) handlePostLoginCommand(command string) {
	switch command {
	case "whoami":
		c.cmdWhoAmI()
	case "enable-2fa":
		c.cmdEnable2FA()
	case "disable-2fa":
		c.cmdDisable2FA()
	case "logout":
		c.cmdLogout()
	case "help":
		c.printPostLoginHelp()
	case "exit":
		c.authService.Logout(c.sessionID)
		fmt.Println("Session ended. Goodbye!")
		os.Exit(0)
	default:
		printError(fmt.Sprintf("Unknown command '%s'. Type 'help' for available commands.", command))
	}
}

func (c *CLI) cmdWhoAmI() {
	user, err := c.authService.WhoAmI(c.sessionID)
	if err != nil {
		printError(err.Error())
		return
	}

	mfaStatus := "Disabled"
	if user.TOTPEnabled {
		mfaStatus = "Enabled ✓"
	}

	lastLogin := "Never"
	if user.LastLogin != nil {
		lastLogin = user.LastLogin.Format("Mon, 02 Jan 2006 15:04:05 MST")
	}

	sessionExpiry := "N/A"
	if user.SessionExpiresAt != nil {
		sessionExpiry = user.SessionExpiresAt.Format("Mon, 02 Jan 2006 15:04:05 MST")
	}

	fmt.Println()
	fmt.Println("  ┌─────────────────────────────────────────────┐")
	fmt.Println("  │            Account Information               │")
	fmt.Println("  ├─────────────────────────────────────────────┤")
	fmt.Printf("  │  %-10s  %-32s│\n", "Username:", user.Username)
	fmt.Printf("  │  %-10s  %-32s│\n", "Registered:", user.CreatedAt.Format("02 Jan 2006 15:04 MST"))
	fmt.Printf("  │  %-10s  %-32s│\n", "2FA:", mfaStatus)
	fmt.Printf("  │  %-10s  %-32s│\n", "Last Login:", lastLogin)
	fmt.Printf("  │  %-10s  %-32s│\n", "Session:", sessionExpiry)
	fmt.Println("  └─────────────────────────────────────────────┘")
	fmt.Println()
}

func (c *CLI) cmdEnable2FA() {
	fmt.Println()

	// Step 1: Generate key (not yet saved)
	key, err := c.authService.GenerateTOTPKey(c.sessionID)
	if err != nil {
		printError(err.Error())
		return
	}

	// Step 2: Display QR code and manual secret
	auth.PrintQRCode(key)

	// Step 3: Verify the user's app is configured correctly before saving
	fmt.Println("  To confirm your authenticator is set up correctly,")
	code, err := c.readLine("  enter the 6-digit code shown in your app: ")
	if err != nil {
		return
	}

	// Step 4: Save only after successful verification
	if err := c.authService.ConfirmAndSaveTOTP(c.sessionID, key.Secret(), code); err != nil {
		printError(err.Error())
		return
	}

	printSuccess("2FA enabled successfully! Your account is now protected.")
	fmt.Println()
}

func (c *CLI) cmdDisable2FA() {
	fmt.Println()
	fmt.Println("  You are about to disable two-factor authentication.")

	code, err := c.readLine("  Enter your current TOTP code to confirm: ")
	if err != nil {
		return
	}

	if err := c.authService.DisableTOTP(c.sessionID, code); err != nil {
		printError(err.Error())
		return
	}

	printSuccess("2FA disabled. Your account no longer requires a TOTP code at login.")
	fmt.Println()
}

func (c *CLI) cmdLogout() {
	c.authService.Logout(c.sessionID)
	c.sessionID = ""
	printSuccess("Logged out successfully.")
	fmt.Println()
}

// ── Help menus ───────────────────────────────────────────────────────────────

func (c *CLI) printPreLoginHelp() {
	fmt.Println()
	fmt.Println("  Available commands:")
	fmt.Println("  ──────────────────────────────────────────────")
	fmt.Println("  register    Create a new user account")
	fmt.Println("  login       Authenticate with username & password")
	fmt.Println("              (+ TOTP code if 2FA is enabled)")
	fmt.Println("  help        Show this help message")
	fmt.Println("  exit        Quit the program")
	fmt.Println()
}

func (c *CLI) printPostLoginHelp() {
	fmt.Println()
	fmt.Println("  Available commands:")
	fmt.Println("  ──────────────────────────────────────────────")
	fmt.Println("  whoami      Show current user details")
	fmt.Println("  enable-2fa  Enable TOTP-based 2FA (Google Authenticator)")
	fmt.Println("  disable-2fa Disable 2FA (requires current TOTP code)")
	fmt.Println("  logout      End the current session")
	fmt.Println("  help        Show this help message")
	fmt.Println("  exit        End session and quit the program")
	fmt.Println()
}

// ── Display helpers ──────────────────────────────────────────────────────────

func printBanner() {
	fmt.Println()
	fmt.Println("  ╔═══════════════════════════════════════════╗")
	fmt.Println("  ║         Osto CLI Login System             ║")
	fmt.Println("  ║   Secure · Containerized · Go-powered     ║")
	fmt.Println("  ╚═══════════════════════════════════════════╝")
	fmt.Println()
}

func printSuccess(msg string) {
	fmt.Printf("  ✓ %s\n", msg)
}

func printWarning(msg string) {
	fmt.Printf("  ⚠ %s\n", msg)
}

func printError(msg string) {
	fmt.Printf("  ✗ Error: %s\n", msg)
}

// formatDuration formats a duration in a human-friendly way.
func formatDuration(d time.Duration) string {
	d = d.Round(time.Second)
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60

	if h > 0 {
		return fmt.Sprintf("%dh %dm %ds", h, m, s)
	} else if m > 0 {
		return fmt.Sprintf("%dm %ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

// Ensure formatDuration is used to avoid the "declared and not used" error
var _ = formatDuration
