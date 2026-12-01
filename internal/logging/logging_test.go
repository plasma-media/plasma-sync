package logging

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestSecretsNeverLogged(t *testing.T) {
	var out bytes.Buffer
	secrets := []string{"password-value", "token=with\"quote", "secret\nwith-newline"}
	logger := New(&out, []string{"DB_PASSWORD=" + secrets[0], "api_token=" + secrets[1], "APP_SECRET=" + secrets[2], "NORMAL=value"})
	logger.Info("failure "+secrets[0], "error", fmt.Errorf("wrapped: %s", secrets[1]), "nested", map[string]string{"item": secrets[2]}, "NEW_PASSWORD", "not-in-env")
	var logged map[string]any
	if err := json.Unmarshal(out.Bytes(), &logged); err != nil {
		t.Fatal(err)
	}
	var check func(any)
	check = func(value any) {
		switch value := value.(type) {
		case string:
			for _, secret := range append(secrets, "not-in-env") {
				if strings.Contains(value, secret) {
					t.Fatalf("secret leaked: %q", value)
				}
			}
		case map[string]any:
			for _, item := range value {
				check(item)
			}
		case []any:
			for _, item := range value {
				check(item)
			}
		}
	}
	check(logged)
	if logged["NEW_PASSWORD"] != "[REDACTED]" {
		t.Fatal(logged)
	}
}

func TestDictionaryPasswordDoesNotChangeLogShape(t *testing.T) {
	var baseline string
	for _, password := range []string{"plasma", "sync", "listening", "a", "[REDACTED]", "unrelated-password"} {
		var out bytes.Buffer
		logger := New(&out, []string{"PLASMA_SYNC_PASSWORD=" + password})
		logger.Info("plasma-sync listening", "addr", "127.0.0.1:8080", "version", "dev")
		logger.Error("error "+password, "error", fmt.Errorf("failure %s", password))
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		var normalized []any
		for _, line := range lines {
			var event map[string]any
			if err := json.Unmarshal([]byte(line), &event); err != nil {
				t.Fatal(err)
			}
			delete(event, "time")
			// Only the fixed event must remain independent of the password.
			// The second event intentionally interpolates a different secret.
			if len(normalized) == 0 {
				normalized = append(normalized, event)
			}
		}
		value, _ := json.Marshal(normalized)
		if baseline == "" {
			baseline = string(value)
		} else if string(value) != baseline {
			t.Fatal("dictionary oracle changes log shape", password, string(value), baseline)
		}
	}
}

func TestStartupAndCLIErrorsRemainReadable(t *testing.T) {
	const password = "diagnostic-password-secret"
	token := "pss_" + strings.Repeat("q", 43)
	for _, detail := range []string{"listen tcp :8080: bind: address already in use", "open /data: permission denied", "usage: plasma-sync devices list | devices revoke ID"} {
		var out bytes.Buffer
		logger := New(&out, []string{"PLASMA_SYNC_PASSWORD=" + password, "OTHER_SECRET=env-secret-value"})
		logger.Error("plasma-sync stopped", "error", fmt.Errorf("%s; password=%s token=%s secret=%s", detail, password, token, "env-secret-value"))
		var event map[string]any
		if err := json.Unmarshal(out.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		value, ok := event["error"].(string)
		if !ok || !strings.Contains(value, detail) {
			t.Fatal("actionable diagnostic hidden", out.String())
		}
		for _, secret := range []string{password, token, "env-secret-value"} {
			if strings.Contains(out.String(), secret) {
				t.Fatal("credential leaked in diagnostic")
			}
		}
	}
	// Runtime device tokens must be removed even when they were never in env.
	var out bytes.Buffer
	logger := New(&out, nil)
	logger.Error("request to "+token, "error", fmt.Errorf("invalid token %s: access denied", token), "nested", map[string]any{"reason": "retry " + token})
	if strings.Contains(out.String(), token) || !strings.Contains(out.String(), "access denied") {
		t.Fatal("runtime token redaction hid diagnostic or leaked token", out.String())
	}
}
