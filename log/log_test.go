package log

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const unsupportedLogFormat = "xml"

func TestNew_JSONFile(t *testing.T) {
	const level = "DEBUG"
	path := filepath.Join(t.TempDir(), "sub", "app.log")
	logger, closeLog, err := New(Config{
		LogLevel:  level,
		LogFormat: "JSON",
		LogOutput: "file",
		LogPath:   path,
	})
	if err != nil {
		t.Fatal(err)
	}

	const message = "hello"
	logger.Debug(message, "time", "not a time.Time")
	if err := closeLog(); err != nil {
		t.Fatal(err)
	}

	logContents, err := os.ReadFile(path) //nolint:gosec // path is under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(logContents, &record); err != nil {
		t.Fatalf("invalid JSON %q: %v", logContents, err)
	}
	if got := record["msg"]; got != message {
		t.Errorf("message = %#v, want %q", got, message)
	}
	if got := record["level"]; got != level {
		t.Errorf("level = %#v, want %q", got, level)
	}
}

func TestNew_FilePathWithParentTraversal(t *testing.T) {
	const filename = "app.log"
	dir := t.TempDir()
	rawPath := filepath.Join(dir, "nested") + "/../" + filename
	_, closeLog, err := New(Config{LogOutput: "file", LogPath: rawPath})
	if err != nil {
		t.Fatal(err)
	}
	if err := closeLog(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, filename)); err != nil {
		t.Fatal(err)
	}
}

func TestNew_RejectsBadConfig(t *testing.T) {
	cases := []struct {
		name   string
		config Config
	}{
		{name: "level", config: Config{LogLevel: "loud"}},
		{name: "format", config: Config{LogFormat: unsupportedLogFormat}},
		{name: "output", config: Config{LogOutput: "printer"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := New(tc.config); err == nil {
				t.Fatalf("New(%+v) succeeded, want an error", tc.config)
			}
		})
	}
}

func TestNew_InvalidFormatDoesNotCreateLogDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "app.log")
	if _, _, err := New(Config{LogFormat: unsupportedLogFormat, LogOutput: "file", LogPath: path}); err == nil {
		t.Fatal("expected an invalid format error")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("os.Stat(%q) = %v, want a not-exist error", dir, err)
	}
}
