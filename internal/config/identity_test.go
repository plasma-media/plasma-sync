package config

import (
	"strings"
	"testing"
)

func TestIdentityConfig(t *testing.T) {
	c, err := Load(func(string) string { return "" })
	if err != nil || !c.MDNS || c.Password != "" {
		t.Fatal(c, err)
	}
	for _, tc := range []struct {
		key, value string
		bad        bool
	}{{"PLASMA_SYNC_MDNS", "false", false}, {"PLASMA_SYNC_MDNS", "invalid", true}, {"PLASMA_SYNC_PASSWORD", strings.Repeat("é", 37), true}, {"PLASMA_SYNC_PASSWORD", strings.Repeat("é", 36), false}} {
		c, err = Load(func(k string) string {
			if k == tc.key {
				return tc.value
			}
			return ""
		})
		if (err != nil) != tc.bad {
			t.Fatal(tc.key, err)
		}
		if err != nil && strings.Contains(err.Error(), tc.value) {
			t.Fatal("secret in error")
		}
		if tc.key == "PLASMA_SYNC_MDNS" && !tc.bad && c.MDNS {
			t.Fatal("disable ignored")
		}
	}
}
