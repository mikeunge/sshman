package main

import (
	"os"

	"github.com/mikeunge/sshman/internal/cli"
	"github.com/mikeunge/sshman/internal/database"
	"github.com/mikeunge/sshman/internal/profiles"
	"github.com/mikeunge/sshman/pkg/config"
	"github.com/mikeunge/sshman/pkg/logger"

	"github.com/pterm/pterm"
)

const (
	defaultConfigPath = "~/.config/sshman/sshman.json"
)

func main() {
	app := cli.App{
		Name:        "sshman",
		Description: "SSH connection management tool.",
		Author:      "@mikeunge",
		Version:     "2.0.0",
		Github:      "https://github.com/mikeunge/sshman",
		Open:        openService,
	}

	if err := app.New().Execute(); err != nil {
		pterm.Error.Printf("%s\n", err.Error())
		os.Exit(1)
	}
}

func openService() (*profiles.ProfileService, func(), error) {
	cfg, err := config.Parse(defaultConfigPath)
	if err != nil {
		return nil, nil, err
	}

	db := &database.DB{Path: cfg.DatabasePath}
	if err = db.Connect(); err != nil {
		return nil, nil, err
	}

	log, err := logger.NewLogger(cfg)
	if err != nil {
		pterm.Warning.Printf("Could not initialize logger: %v\n", err)
		log = nil // a nil logger is valid and drops everything
	}

	service := &profiles.ProfileService{
		DB:                db,
		MaskInput:         cfg.MaskInput,
		DecryptionRetries: cfg.DecryptionRetries,
		Logger:            log,
	}
	release := func() {
		log.Close()
		db.Disconnect()
	}
	return service, release, nil
}
