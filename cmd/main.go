package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/vishnukothakapu/cli-login-system/internal/auth"
	"github.com/vishnukothakapu/cli-login-system/internal/cli"
	"github.com/vishnukothakapu/cli-login-system/internal/db"
)

func main() {
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		// Use a local file by default if not in Docker
		dbPath = "cli_login.db"
	}

	// Ensure directory exists if path contains directories
	if dir := filepath.Dir(dbPath); dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			log.Fatalf("Failed to create database directory: %v", err)
		}
	}

	database, err := db.InitDB(dbPath)
	if err != nil {
		log.Fatalf("Database initialization failed: %v", err)
	}
	defer database.Close()

	authService := auth.NewAuthService(database)

	appCLI, err := cli.NewCLI(authService)
	if err != nil {
		log.Fatalf("Failed to initialize CLI: %v", err)
	}

	appCLI.Run()
}
