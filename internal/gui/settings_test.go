package gui

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSettingsRoundTripAndDefaults(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "cormorant.db")

	if got := loadSettings(db); got != defaultSettings() {
		t.Fatalf("缺文件应回默认值: %+v", got)
	}
	want := guiSettings{ShowFull: true, ExcludeEnv: true, IncludeHidden: true}
	if err := want.save(db); err != nil {
		t.Fatal(err)
	}
	if got := loadSettings(db); got != want {
		t.Fatalf("往返不一致: got %+v want %+v", got, want)
	}
	if err := os.WriteFile(settingsPath(db), []byte("{坏"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadSettings(db); got != defaultSettings() {
		t.Fatalf("损坏应回默认值: %+v", got)
	}
}
