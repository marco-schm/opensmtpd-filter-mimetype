package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMaxInspectBytesDefault(t *testing.T) {
	for content, want := range map[string]int{
		"log_level: info\n":       50 << 20,
		"max_inspect_bytes: 0\n":  0, // explicitly unlimited
		"max_inspect_bytes: 42\n": 42,
	} {
		file := filepath.Join(t.TempDir(), "filter.yaml")
		if err := os.WriteFile(file, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, _, _, err := LoadConfig(file)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.MaxInspectBytes != want {
			t.Errorf("%q: got %d, want %d", content, cfg.MaxInspectBytes, want)
		}
	}
}
