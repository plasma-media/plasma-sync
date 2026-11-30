// Package logging creates structured logs with environment-secret redaction.
package logging

import (
	"encoding/json"
	"io"
	"log/slog"
	"strings"

	"github.com/plasma-media/plasma-sync/internal/config"
)

// New redacts sensitive attributes and known secret environment values, even
// inside messages or wrapped errors. The environment is captured at startup.
func New(out io.Writer, environ []string) *slog.Logger {
	var secrets []string
	for _, entry := range environ {
		key, value, ok := strings.Cut(entry, "=")
		if ok && value != "" && config.SensitiveKey(key) {
			secrets = append(secrets, value)
		}
	}
	return slog.New(slog.NewJSONHandler(&redactor{out: out, secrets: secrets}, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if config.SensitiveKey(a.Key) {
				return slog.String(a.Key, "[REDACTED]")
			}
			return a
		},
	}))
}

type redactor struct {
	out     io.Writer
	secrets []string
}

func (w *redactor) Write(p []byte) (int, error) {
	// Walk decoded JSON so quotes, newlines and numeric fields remain valid JSON.
	var value any
	if err := json.Unmarshal(p, &value); err != nil {
		return 0, err
	}
	var clean func(any) any
	clean = func(v any) any {
		switch v := v.(type) {
		case string:
			for _, secret := range w.secrets {
				v = strings.ReplaceAll(v, secret, "[REDACTED]")
			}
			return v
		case map[string]any:
			result := make(map[string]any, len(v))
			for key, item := range v {
				result[clean(key).(string)] = clean(item)
			}
			return result
		case []any:
			for i := range v {
				v[i] = clean(v[i])
			}
			return v
		default:
			return v
		}
	}
	data, err := json.Marshal(clean(value))
	if err != nil {
		return 0, err
	}
	data = append(data, '\n')
	_, err = w.out.Write(data)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}
