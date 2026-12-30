package main

import (
	"maps"
	"strings"
	"testing"
)

// with returns a copy of env with one other value.
func with(env map[string]string, name, value string) map[string]string {
	env = maps.Clone(env)
	env[name] = value
	return env
}

func TestSettings(t *testing.T) {
	compose := map[string]string{"PUBLIC_URL": "http://localhost:8080", "DATABASE": "app:dev-only-app@tcp(mysql)/x",
		"SMTP_SERVER": "mail:1025", "MAIL_FROM": "notes@example.com"}
	real := map[string]string{"PUBLIC_URL": "https://notes.example.com", "DATABASE": "app:secret@tcp(mysql)/x",
		"SMTP_SERVER": "smtp.example.com:587", "MAIL_FROM": "notes@example.com", "HSTS": "8760h", "TRUSTED_PROXY": "10.0.0.5, fd00::/8"}
	for _, c := range []struct {
		name  string
		env   map[string]string
		wrong string // what the error says; empty if there is none
	}{
		{"compose", compose, ""},
		{"real", real, ""},
		{"no address", with(real, "PUBLIC_URL", ""), "PUBLIC_URL"},
		{"without HTTPS", with(real, "PUBLIC_URL", "http://notes.example.com"), "https://"},
		{"with a path", with(real, "PUBLIC_URL", "https://example.com/notes"), "PUBLIC_URL"},
		{"known password", with(compose, "PUBLIC_URL", "https://notes.example.com"), "DATABASE"},
		{"wrong proxy", with(real, "TRUSTED_PROXY", "nginx"), "TRUSTED_PROXY"},
		{"wrong HSTS", with(real, "HSTS", "1 year"), "HSTS"},
		{"no mail server", with(real, "SMTP_SERVER", ""), "SMTP_SERVER"},
		{"mail server without a port", with(real, "SMTP_SERVER", "smtp.example.com"), "SMTP_SERVER"},
		{"port with TLS from the start", with(real, "SMTP_SERVER", "smtp.example.com:465"), "587"},
		{"no sender", with(real, "MAIL_FROM", ""), "MAIL_FROM"},
		{"sender with a name", with(real, "MAIL_FROM", "Notes <notes@example.com>"), "MAIL_FROM"},
	} {
		config, err := settings(func(name string) string { return c.env[name] })
		if (err == nil) != (c.wrong == "") || err != nil && !strings.Contains(err.Error(), c.wrong) {
			t.Errorf("%s: %v", c.name, err)
		}
		if c.name == "real" && (len(config.Proxies) != 2 || config.HSTS == 0) {
			t.Errorf("%s: %+v", c.name, config)
		}
	}
}
