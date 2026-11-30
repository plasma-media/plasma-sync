package config

import "testing"

func TestLoad(t *testing.T) {
	c, err := Load(func(string) string { return "" })
	if err != nil || c.Addr != ":8080" || c.DataDir != "/data" || c.TrustProxy {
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
	}
	for _, tc := range cases {
		t.Run(tc.key+tc.value, func(t *testing.T) {
			_, err := Load(func(k string) string {
				if k == tc.key {
					return tc.value
				}
				return ""
			})
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, err=%v", tc.valid, err)
			}
		})
	}
}
