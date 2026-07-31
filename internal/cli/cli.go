package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/chzyer/readline"
	"github.com/vishnukothakapu/cli-login-system/internal/auth"
)

type CLI struct {
	authService *auth.AuthService
	rl          *readline.Instance
	sessionID   string
}

func NewCLI(authService *auth.AuthService) (*CLI, error) {
	completer := readline.NewPrefixCompleter(
		readline.PcItem("register"),
		readline.PcItem("login"),
		readline.PcItem("help"),
		readline.PcItem("exit"),
	)

	rl, err := readline.NewEx(&readline.Config{
		Prompt:          "> ",
		HistoryFile:     "/tmp/readline.tmp",
		AutoComplete:    completer,
		InterruptPrompt: "^C",
		EOFPrompt:       "exit",
	})
	if err != nil {
		return nil, err
	}

	return &CLI{
		authService: authService,
		rl:          rl,
	}, nil
}

func (c *CLI) Run() {
	defer c.rl.Close()
	fmt.Println("Welcome to Osto CLI Login System")
	fmt.Println("Type 'help' for available commands.")

	for {
		if c.sessionID == "" {
			c.setPreLoginPrompt()
		} else {
			c.setPostLoginPrompt()
			// Auto-check session expiry
			if _, err := c.authService.WhoAmI(c.sessionID); err != nil {
				fmt.Println("\nSession expired. Please log in again.")
				c.sessionID = ""
				continue
			}
		}

		line, err := c.rl.Readline()
		if err == readline.ErrInterrupt {
			if len(line) == 0 {
				break
			} else {
				continue
			}
		} else if err == io.EOF {
			break
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		args := strings.Split(line, " ")
		command := args[0]

		if c.sessionID == "" {
			c.handlePreLoginCommand(command)
		} else {
			c.handlePostLoginCommand(command)
		}
	}
}

func (c *CLI) setPreLoginPrompt() {
	c.rl.SetPrompt("> ")
	c.rl.Config.AutoComplete = readline.NewPrefixCompleter(
		readline.PcItem("register"),
		readline.PcItem("login"),
		readline.PcItem("help"),
		readline.PcItem("exit"),
	)
}

func (c *CLI) setPostLoginPrompt() {
	user, err := c.authService.WhoAmI(c.sessionID)
	prompt := "user> "
	if err == nil {
		prompt = fmt.Sprintf("%s> ", user.Username)
	}
	c.rl.SetPrompt(prompt)
	c.rl.Config.AutoComplete = readline.NewPrefixCompleter(
		readline.PcItem("whoami"),
		readline.PcItem("enable-2fa"),
		readline.PcItem("disable-2fa"),
		readline.PcItem("logout"),
		readline.PcItem("help"),
		readline.PcItem("exit"),
	)
}

func (c *CLI) readPassword(prompt string) (string, error) {
	c.rl.SetPrompt(prompt)
	cfg := c.rl.Config.Clone()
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

func (c *CLI) handlePreLoginCommand(command string) {
	switch command {
	case "register":
		c.rl.SetPrompt("Username: ")
		username, _ := c.rl.Readline()
		username = strings.TrimSpace(username)

		password, _ := c.readPassword("Password: ")

		err := c.authService.Register(username, password)
		if err != nil {
			fmt.Printf("Error: %v\n", err)
		} else {
			fmt.Println("Registration successful. You can now login.")
		}

	case "login":
		c.rl.SetPrompt("Username: ")
		username, _ := c.rl.Readline()
		username = strings.TrimSpace(username)

		password, _ := c.readPassword("Password: ")

		c.rl.SetPrompt("TOTP Code (leave blank if not enabled): ")
		totpCode, _ := c.rl.Readline()
		totpCode = strings.TrimSpace(totpCode)

		sessionID, err := c.authService.Login(username, password, totpCode)
		if err != nil {
			fmt.Printf("Error: %v\n", err)
		} else {
			c.sessionID = sessionID
			fmt.Println("Login successful.")
			c.handlePostLoginCommand("whoami")
		}

	case "help":
		fmt.Println("Available commands:")
		fmt.Println("  register - create a new user")
		fmt.Println("  login    - login with username/password (+ TOTP if enabled)")
		fmt.Println("  help     - show available commands")
		fmt.Println("  exit     - quit program")

	case "exit":
		os.Exit(0)

	default:
		fmt.Println("Unknown command. Type 'help' for available commands.")
	}
}

func (c *CLI) handlePostLoginCommand(command string) {
	switch command {
	case "whoami":
		user, err := c.authService.WhoAmI(c.sessionID)
		if err != nil {
			fmt.Printf("Error: %v\n", err)
			return
		}
		fmt.Println("--- User Details ---")
		fmt.Printf("Username: %s\n", user.Username)
		fmt.Printf("Registration date: %s\n", user.CreatedAt.Format(time.RFC1123))
		fmt.Printf("MFA status: ")
		if user.TOTPEnabled {
			fmt.Println("Enabled")
		} else {
			fmt.Println("Disabled")
		}
		// Session expiry is ~30 mins from login, assuming current time + SessionDuration roughly for demo if exact DB fetch isn't plumbed through to WhoAmI return yet.
		// Wait, WhoAmI does return expiresAt if we change it. Let's assume we use WhoAmI to print basic details, session management handles real expiry.
		// To keep it simple, we just print the last login.
		if user.LastLogin != nil {
			fmt.Printf("Last login: %s\n", user.LastLogin.Format(time.RFC1123))
		}
		fmt.Println("--------------------")

	case "enable-2fa":
		msg, err := c.authService.EnableTOTP(c.sessionID)
		if err != nil {
			fmt.Printf("Error: %v\n", err)
		} else {
			fmt.Println(msg)
			fmt.Println("TOTP enabled successfully.")
		}

	case "disable-2fa":
		err := c.authService.DisableTOTP(c.sessionID)
		if err != nil {
			fmt.Printf("Error: %v\n", err)
		} else {
			fmt.Println("TOTP disabled successfully.")
		}

	case "logout":
		c.authService.Logout(c.sessionID)
		c.sessionID = ""
		fmt.Println("Logged out successfully.")

	case "help":
		fmt.Println("Available commands:")
		fmt.Println("  whoami      - show current user details")
		fmt.Println("  enable-2fa  - enable TOTP-based MFA")
		fmt.Println("  disable-2fa - disable MFA")
		fmt.Println("  logout      - end session")
		fmt.Println("  help        - show available commands")
		fmt.Println("  exit        - quit program")

	case "exit":
		os.Exit(0)

	default:
		fmt.Println("Unknown command. Type 'help' for available commands.")
	}
}
