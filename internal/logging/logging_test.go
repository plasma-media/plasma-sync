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
