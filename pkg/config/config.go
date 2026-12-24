package config

import (
	"cmp"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/mikeunge/sshman/pkg/helpers"
)

const (
	defaultDatabasePath      = "~/.local/share/sshman/sshman.db"
	defaultLoggingPath       = "~/.local/share/sshman/sshman.log"
	defaultMaskInput         = true
	defaultDecryptionRetries = 1
)

type Config struct {
	DatabasePath      string `json:"databasepath"`
	LoggingPath       string `json:"logpath"`
	MaskInput         bool   `json:"maskInput"`
	DecryptionRetries int    `json:"decryptionRetries"`
}

// Parse reads the config file, everything it does not set keeps its default.
func Parse(path string) (Config, error) {
	config := Config{
		MaskInput:         defaultMaskInput,
		DecryptionRetries: defaultDecryptionRetries,
	}

	path = helpers.SanitizePath(path)
	if helpers.FileExists(path) {
		data, err := helpers.ReadFile(path)
		if err != nil {
			return config, err
		}
		if err = json.Unmarshal(data, &config); err != nil {
			return config, err
		}
	}

	config.DatabasePath = helpers.SanitizePath(cmp.Or(config.DatabasePath, defaultDatabasePath))
	config.LoggingPath = helpers.SanitizePath(cmp.Or(config.LoggingPath, defaultLoggingPath))
	for _, p := range []string{config.DatabasePath, config.LoggingPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			return config, err
		}
	}
	return config, nil
}
