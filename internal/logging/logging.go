// Package logging emits structured diagnostics without credentials.
package logging

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"sort"
	"strings"

	"github.com/plasma-media/plasma-sync/internal/config"
)

var deviceTokenPattern = regexp.MustCompile(`pss_[A-Za-z0-9_-]+`)

func New(out io.Writer, environ []string) *slog.Logger {
	var secrets []string
	for _, entry := range environ {
		key, value, ok := strings.Cut(entry, "=")
		if ok && value != "" && config.SensitiveKey(key) {
			secrets = append(secrets, value)
		}
	}
	// Replace longer overlapping credentials first, in one pass: a short
	// password must not prevent removal of a longer token containing it.
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	patterns := []string{deviceTokenPattern.String()}
	for _, secret := range secrets {
		patterns = append(patterns, regexp.QuoteMeta(secret))
	}
	credentials := regexp.MustCompile(strings.Join(patterns, "|"))
	scrub := func(value string) string { return credentials.ReplaceAllString(value, "[REDACTED]") }
	var clean func(any) any
	clean = func(v any) any {
		switch v := v.(type) {
		case string:
			return scrub(v)
		case map[string]any:
			result := make(map[string]any, len(v))
			for key, item := range v {
				if config.SensitiveKey(key) {
					result[scrub(key)] = "[REDACTED]"
				} else {
					result[scrub(key)] = clean(item)
				}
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
	return slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if config.SensitiveKey(a.Key) {
			return slog.String(a.Key, "[REDACTED]")
		}
		switch a.Key {
		case slog.TimeKey, slog.LevelKey:
			return a
		case slog.MessageKey:
			// These are fixed application events, independent of secret input.
			// Keep them unchanged even for a dictionary password such as "plasma".
			switch a.Value.String() {
			case "plasma-sync stopped", "staging cleanup failed", "mDNS unavailable", "plasma-sync listening", "plasma-sync shutdown complete", "request failed":
				return a
			}
		case "method", "route", "addr", "version":
			return a // Explicitly public application metadata.
		}
		v := a.Value.Resolve()
		if v.Kind() == slog.KindString {
			return slog.String(a.Key, scrub(v.String()))
		}
		if v.Kind() == slog.KindAny {
			if err, ok := v.Any().(error); ok {
				return slog.String(a.Key, scrub(err.Error()))
			}
			data, err := json.Marshal(v.Any())
			if err != nil {
				return slog.String(a.Key, scrub(fmt.Sprint(v.Any())))
			}
			var decoded any
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.UseNumber()
			if dec.Decode(&decoded) != nil {
				return slog.String(a.Key, "[unavailable]")
			}
			return slog.Any(a.Key, clean(decoded))
		}
		return a
	}}))
}
