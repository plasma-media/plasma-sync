// Package logging emits fixed event messages and explicitly public metadata.
// Redaction never depends on a password value, avoiding dictionary oracles.
package logging

import (
	"github.com/plasma-media/plasma-sync/internal/config"
	"io"
	"log/slog"
)

func New(out io.Writer, _ []string) *slog.Logger {
	return slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if config.SensitiveKey(a.Key) {
			return slog.String(a.Key, "[REDACTED]")
		}
		switch a.Key {
		case slog.TimeKey, slog.LevelKey:
			return a
		case slog.MessageKey:
			switch a.Value.String() {
			case "plasma-sync stopped", "staging cleanup failed", "mDNS unavailable", "plasma-sync listening", "plasma-sync shutdown complete", "request failed":
				return a
			default:
				return slog.String(a.Key, "[message omitted]")
			}
		case "method", "route", "addr", "version":
			return a // Fixed schema, never request body/header/error.
		default:
			return slog.String(a.Key, "[REDACTED]")
		}
	}}))
}
