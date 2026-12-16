// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func validEmail() EmailConfig {
	return EmailConfig{
		Host: "smtp.example.com", Port: 465, TLSMode: "implicit",
		From: "boundary@example.com", To: []string{"ops@example.com", "sec@example.com"},
		Username: "mailer", PasswordRef: "env://SMTP_PASSWORD_REF",
		ControllerAddr: "https://boundary.example.com",
	}
}

func TestEmailConfigValidate(t *testing.T) {
	long := strings.Repeat("a", 250) + "@example.com"
	many := make([]string, 11)
	for i := range many {
		many[i] = fmt.Sprintf("u%d@example.com", i)
	}
	tests := []struct {
		name string
		mut  func(*EmailConfig)
		ok   bool
	}{
		{"valid", func(*EmailConfig) {}, true},
		{"valid starttls no auth", func(c *EmailConfig) { c.TLSMode = "starttls"; c.Username = ""; c.PasswordRef = "" }, true},
		{"valid file ref", func(c *EmailConfig) { c.PasswordRef = "file:///run/secrets/smtp" }, true},
		{"public ip host", func(c *EmailConfig) { c.Host = "93.184.216.34" }, true},
		{"empty host", func(c *EmailConfig) { c.Host = "" }, false},
		{"host userinfo", func(c *EmailConfig) { c.Host = "u:p@smtp.example.com" }, false},
		{"host with port", func(c *EmailConfig) { c.Host = "smtp.example.com:25" }, false},
		{"host scheme", func(c *EmailConfig) { c.Host = "https://smtp.example.com" }, false},
		{"loopback ip", func(c *EmailConfig) { c.Host = "127.0.0.1" }, false},
		{"private ip", func(c *EmailConfig) { c.Host = "10.0.0.5" }, false},
		{"metadata ip", func(c *EmailConfig) { c.Host = "169.254.169.254" }, false},
		{"port zero", func(c *EmailConfig) { c.Port = 0 }, false},
		{"port high", func(c *EmailConfig) { c.Port = 65536 }, false},
		{"tls missing", func(c *EmailConfig) { c.TLSMode = "" }, false},
		{"tls none", func(c *EmailConfig) { c.TLSMode = "none" }, false},
		{"tls plain", func(c *EmailConfig) { c.TLSMode = "plain" }, false},
		{"from empty", func(c *EmailConfig) { c.From = "" }, false},
		{"from display name", func(c *EmailConfig) { c.From = "Boundary <b@example.com>" }, false},
		{"from comment", func(c *EmailConfig) { c.From = "b@example.com (x)" }, false},
		{"from crlf", func(c *EmailConfig) { c.From = "b@example.com\r\nBcc: x@example.com" }, false},
		{"from nul", func(c *EmailConfig) { c.From = "b\x00@example.com" }, false},
		{"from whitespace", func(c *EmailConfig) { c.From = "b @example.com" }, false},
		{"from too long", func(c *EmailConfig) { c.From = long }, false},
		{"to empty", func(c *EmailConfig) { c.To = nil }, false},
		{"to too many", func(c *EmailConfig) { c.To = many }, false},
		{"to duplicate", func(c *EmailConfig) { c.To = []string{"a@example.com", "A@example.com"} }, false},
		{"to group", func(c *EmailConfig) { c.To = []string{"g: a@example.com;"} }, false},
		{"to display name", func(c *EmailConfig) { c.To = []string{"A <a@example.com>"} }, false},
		{"inline password", func(c *EmailConfig) { c.PasswordRef = "hunter2hunter2" }, false},
		{"relative file ref", func(c *EmailConfig) { c.PasswordRef = "file://rel/path" }, false},
		{"bad env ref", func(c *EmailConfig) { c.PasswordRef = "env://1 BAD" }, false},
		{"username without password", func(c *EmailConfig) { c.PasswordRef = "" }, false},
		{"username newline", func(c *EmailConfig) { c.Username = "a\nb" }, false},
		{"controller http", func(c *EmailConfig) { c.ControllerAddr = "http://boundary.example.com" }, false},
		{"controller userinfo", func(c *EmailConfig) { c.ControllerAddr = "https://u:p@boundary.example.com" }, false},
		{"controller empty", func(c *EmailConfig) { c.ControllerAddr = "" }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := validEmail()
			tt.mut(&c)
			err := c.Validate()
			if tt.ok {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !errors.Is(err, ErrInvalidEmailConfig) {
				t.Fatalf("want ErrInvalidEmailConfig, got %v", err)
			}
			for _, leak := range []string{c.Host, c.From, c.PasswordRef, c.ControllerAddr, "hunter2"} {
				if leak != "" && strings.Contains(err.Error(), leak) {
					t.Fatalf("error leaks a value: %q", err)
				}
			}
		})
	}
}

func TestEmailConfigNeverFormatsSettings(t *testing.T) {
	c := validEmail()
	for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
		for _, out := range []string{fmt.Sprintf(f, c), fmt.Sprintf(f, &c)} {
			for _, leak := range []string{"SMTP_PASSWORD_REF", "smtp.example.com", "ops@example.com", "mailer"} {
				if strings.Contains(out, leak) {
					t.Fatalf("%s output contains %q: %s", f, leak, out)
				}
			}
		}
	}
}
