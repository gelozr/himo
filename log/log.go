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

func resolveConfig(configs []Config) Config {
	var firstConfig Config
	if len(configs) > 0 {
		firstConfig = configs[0]
	}

	return Config{
		LogLevel:  cmp.Or(firstConfig.LogLevel, "info"),
		LogFormat: cmp.Or(firstConfig.LogFormat, "text"),
		LogPath:   cmp.Or(firstConfig.LogPath, "./log/app.log"),
		LogOutput: cmp.Or(firstConfig.LogOutput, "stdout"),
	}
}

// New returns a logger and a close function that releases the log file, if any.
func New(configs ...Config) (*slog.Logger, func() error, error) {
	cfg := resolveConfig(configs)

	var minLevel slog.Level
	if err := minLevel.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		return nil, nil, fmt.Errorf("log level: %w", err)
	}

	normalizedFormat := strings.ToLower(cfg.LogFormat)
	if normalizedFormat != "text" && normalizedFormat != "json" {
		return nil, nil, fmt.Errorf("unknown log format %q", cfg.LogFormat)
	}

	var (
		output      *os.File
		closeOutput func() error
	)
	switch strings.ToLower(cfg.LogOutput) {
	case "stdout":
		output, closeOutput = os.Stdout, func() error { return nil }
	case "file":
		file, err := openLogFile(cfg.LogPath)
		if err != nil {
			return nil, nil, err
		}
		output, closeOutput = file, file.Close
	default:
		return nil, nil, fmt.Errorf("unknown log output %q", cfg.LogOutput)
	}

	handlerOptions := &slog.HandlerOptions{Level: minLevel}
	var handler slog.Handler
	if normalizedFormat == "json" {
		handler = slog.NewJSONHandler(output, handlerOptions)
	} else {
		handler = slog.NewTextHandler(output, handlerOptions)
	}
	return slog.New(handler), closeOutput, nil
}

func openLogFile(rawPath string) (*os.File, error) {
	// Keep intermediate directories before .. so the original path can be opened.
	if parent, _ := filepath.Split(rawPath); parent != "" {
		if err := os.MkdirAll(parent, 0o750); err != nil {
			return nil, fmt.Errorf("create output dir: %w", err)
		}
	}
	file, err := os.OpenFile(rawPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open output file: %w", err)
	}
	return file, nil
}
