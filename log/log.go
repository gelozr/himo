// Package log builds a configured *slog.Logger. Use slog.Handler as the seam
// for other backends instead of wrapping the logger.
package log

import (
	"cmp"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// Config selects the log level, format and output. Empty fields use the defaults.
type Config struct {
	LogLevel  string // debug, info, warn, error (default info)
	LogFormat string // text or json (default text)
	LogPath   string // used when LogOutput is file (default ./log/app.log)
	LogOutput string // stdout or file (default stdout)
}

func resolveConfig(cfg []Config) Config {
	var c Config
	if len(cfg) > 0 {
		c = cfg[0]
	}

	return Config{
		LogLevel:  cmp.Or(c.LogLevel, "info"),
		LogFormat: cmp.Or(c.LogFormat, "text"),
		LogPath:   cmp.Or(c.LogPath, "./log/app.log"),
		LogOutput: cmp.Or(c.LogOutput, "stdout"),
	}
}

// New returns a logger and a close function that releases the log file, if any.
func New(c ...Config) (*slog.Logger, func() error, error) {
	cfg := resolveConfig(c)

	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		return nil, nil, fmt.Errorf("log level: %w", err)
	}

	format := strings.ToLower(cfg.LogFormat)
	switch format {
	case "text", "json":
	default:
		return nil, nil, fmt.Errorf("unknown log format %q", cfg.LogFormat)
	}

	var (
		output  *os.File
		closeFn func() error
	)
	switch strings.ToLower(cfg.LogOutput) {
	case "stdout":
		output, closeFn = os.Stdout, func() error { return nil }
	case "file":
		var err error
		output, err = openLogFile(cfg.LogPath)
		if err != nil {
			return nil, nil, err
		}
		closeFn = output.Close
	default:
		return nil, nil, fmt.Errorf("unknown log output %q", cfg.LogOutput)
	}

	opts := &slog.HandlerOptions{Level: level}
	var handler slog.Handler
	if format == "json" {
		handler = slog.NewJSONHandler(output, opts)
	} else {
		handler = slog.NewTextHandler(output, opts)
	}
	return slog.New(handler), closeFn, nil
}

func openLogFile(path string) (*os.File, error) {
	if dir, _ := filepath.Split(path); dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create output dir: %w", err)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open output file: %w", err)
	}
	return f, nil
}
