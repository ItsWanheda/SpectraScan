package observability

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)
func NewLogger(level string, output io.Writer) (*slog.Logger, error) {
	var severity slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug": severity = slog.LevelDebug
	case "info": severity = slog.LevelInfo
	case "warn": severity = slog.LevelWarn
	case "error": severity = slog.LevelError
	default: return nil, fmt.Errorf("unsupported log level %q", level)
	}
	if output == nil { output = os.Stdout }
	return slog.New(slog.NewJSONHandler(output, &slog.HandlerOptions{Level:severity})), nil
}
