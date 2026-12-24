package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsePartialConfigKeepsDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	db := filepath.Join(dir, "data", "profiles") // no extension
	path := filepath.Join(dir, "sshman.json")
	json := `{"databasepath": "` + db + `", "logpath": "` + filepath.Join(dir, "log", "x.log") + `"}`
	if err := os.WriteFile(path, []byte(json), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.MaskInput || cfg.DecryptionRetries != 1 || cfg.DatabasePath != db {
		t.Fatalf("unexpected config %+v", cfg)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatal("the database path must not be created as a directory")
	}
	if _, err := os.Stat(filepath.Dir(db)); err != nil {
		t.Fatal(err)
	}
}

func TestParseMissingDatabasePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sshman.json")
	if err := os.WriteFile(path, []byte(`{"maskInput": false}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaskInput || !strings.HasSuffix(cfg.DatabasePath, "sshman.db") {
		t.Fatalf("unexpected config %+v", cfg)
	}
}
