package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSaveConfigUsesReceiver(t *testing.T) {
	oldGlobal := AppConfig
	t.Cleanup(func() { AppConfig = oldGlobal })
	AppConfig = Config{ID: "global"}

	cfg := Config{ID: "receiver", AccessToken: "secret"}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := cfg.SaveConfig(path); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var got Config
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.ID != cfg.ID || got.AccessToken != cfg.AccessToken {
		t.Fatalf("saved config = %#v, want receiver %#v", got, cfg)
	}
}

func TestSaveConfigRestrictsPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose Unix permission bits consistently")
	}

	path := filepath.Join(t.TempDir(), "config.json")
	cfg := Config{ID: "test", AccessToken: "secret"}
	if err := cfg.SaveConfig(path); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("config permissions = %04o, want 0600", got)
	}
}

func TestSaveConfigAtomicOverwritePreservesPermissionsAndLeavesNoTempFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose Unix permission bits consistently")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"id":"old"}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg := Config{ID: "new", AccessToken: "new-secret"}
	if err := cfg.SaveConfig(path); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("overwritten config permissions = %04o, want 0600", got)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var got Config
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.ID != cfg.ID || got.AccessToken != cfg.AccessToken {
		t.Fatalf("saved config = %#v, want %#v", got, cfg)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.json" {
		t.Fatalf("unexpected directory entries after SaveConfig: %v", entries)
	}
}

func TestSaveConfigNilPreservesExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	original := []byte(`{"id":"keep-me"}`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	var nilCfg *Config
	if err := nilCfg.SaveConfig(path); err == nil {
		t.Fatal("expected error for nil Config")
	}
	if err := (&Config{}).SaveConfig(""); err == nil {
		t.Fatal("expected error for empty path")
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != string(original) {
		t.Fatalf("existing file mutated: got %q, want %q", got, original)
	}
}
