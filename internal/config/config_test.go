package config

import "testing"

func TestLoad(t *testing.T) {
	c, err := Load(func(string) string { return "" })
	if err != nil || c.Addr != ":8080" || c.DataDir != "/data" || c.TrustProxy || c.MaxStorageBytes != DefaultMaxStorageBytes {
		t.Fatalf("defaults: %+v, %v", c, err)
	}
	cases := []struct {
		key, value string
		valid      bool
	}{
		{"PLASMA_SYNC_ADDR", "127.0.0.1:9090", true}, {"PLASMA_SYNC_ADDR", "[::]:9090", true},
		{"PLASMA_SYNC_ADDR", ":0", false}, {"PLASMA_SYNC_ADDR", "oops", false},
		{"PLASMA_SYNC_DATA_DIR", "relative", false}, {"PLASMA_SYNC_TRUST_PROXY", "yes", false},
		{"PLASMA_SYNC_TRUST_PROXY", "true", true}, {"PLASMA_SYNC_PUBLIC_URL", "https://sync.example.org", true},
		{"PLASMA_SYNC_PUBLIC_URL", "http://192.168.1.2:8080", true}, {"PLASMA_SYNC_PUBLIC_URL", "http://[fd00::1]", true},
		{"PLASMA_SYNC_PUBLIC_URL", "http://example.org", false}, {"PLASMA_SYNC_PUBLIC_URL", "http://8.8.8.8", false},
		{"PLASMA_SYNC_PUBLIC_URL", "https://user:password@example.org", false}, {"PLASMA_SYNC_PUBLIC_URL", "https://example.org?token=bad", false},
		{"PLASMA_SYNC_MAX_STORAGE", "1GiB", true}, {"PLASMA_SYNC_MAX_STORAGE", "512MiB", true},
		{"PLASMA_SYNC_MAX_STORAGE", "262144", true}, {"PLASMA_SYNC_MAX_STORAGE", "1TiB", true},
		{"PLASMA_SYNC_MAX_STORAGE", "0", false}, {"PLASMA_SYNC_MAX_STORAGE", "-5", false},
		{"PLASMA_SYNC_MAX_STORAGE", "1GB", false}, {"PLASMA_SYNC_MAX_STORAGE", "banana", false},
	}
	for _, tc := range cases {
		t.Run(tc.key+tc.value, func(t *testing.T) {
			c, err := Load(func(k string) string {
				if k == tc.key {
					return tc.value
				}
				return ""
			})
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, err=%v", tc.valid, err)
			}
			if err == nil && tc.key == "PLASMA_SYNC_MAX_STORAGE" && c.MaxStorageBytes <= 0 {
				t.Fatalf("max storage not applied: %+v", c)
			}
		})
	}
	if c, err := Load(func(string) string { return "" }); err != nil || c.MaxStorageBytes != 1<<30 {
		t.Fatalf("default storage limit: %+v %v", c, err)
	}
}
