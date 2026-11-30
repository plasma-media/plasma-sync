// Package config validates the server environment without exposing its values in errors.
package config

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	Addr       string
	DataDir    string
	PublicURL  string
	TrustProxy bool
}

func Load(getenv func(string) string) (Config, error) {
	c := Config{Addr: ":8080", DataDir: "/data"}
	if v := getenv("PLASMA_SYNC_ADDR"); v != "" {
		c.Addr = v
	}
	if v := getenv("PLASMA_SYNC_DATA_DIR"); v != "" {
		c.DataDir = v
	}
	_, port, err := net.SplitHostPort(c.Addr)
	if err != nil {
		return c, fmt.Errorf("PLASMA_SYNC_ADDR must be host:port")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return c, fmt.Errorf("PLASMA_SYNC_ADDR port must be between 1 and 65535")
	}
	if !filepath.IsAbs(c.DataDir) {
		return c, fmt.Errorf("PLASMA_SYNC_DATA_DIR must be an absolute directory path")
	}
	c.PublicURL = getenv("PLASMA_SYNC_PUBLIC_URL")
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "https" && u.Scheme != "http") {
			return c, fmt.Errorf("PLASMA_SYNC_PUBLIC_URL must be an HTTP(S) origin without credentials, query or fragment")
		}
		if u.Scheme == "http" {
			ip := net.ParseIP(u.Hostname())
			if ip == nil || !ip.IsPrivate() {
				return c, fmt.Errorf("PLASMA_SYNC_PUBLIC_URL HTTP requires a literal private IP address; use HTTPS otherwise")
			}
		}
		if u.Port() != "" {
			n, err := strconv.Atoi(u.Port())
			if err != nil || n < 1 || n > 65535 {
				return c, fmt.Errorf("PLASMA_SYNC_PUBLIC_URL has an invalid port")
			}
		}
	}
	if v := getenv("PLASMA_SYNC_TRUST_PROXY"); v != "" {
		if v != "true" && v != "false" {
			return c, fmt.Errorf("PLASMA_SYNC_TRUST_PROXY must be true or false")
		}
		c.TrustProxy = v == "true"
	}
	return c, nil
}

// SensitiveKey is shared by the logger's attribute filter.
func SensitiveKey(key string) bool {
	key = strings.ToUpper(key)
	return strings.Contains(key, "PASSWORD") || strings.Contains(key, "TOKEN") || strings.Contains(key, "SECRET")
}
