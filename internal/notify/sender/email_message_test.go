// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package sender

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/boundary/internal/notify"
)

var updateGolden = flag.Bool("update-email-golden", false, "rewrite email golden files")

var testEmailParams = EmailMessageParams{
	From:           "boundary@example.com",
	To:             []string{"ops@example.com", "sec@example.com"},
	ControllerAddr: "https://boundary.example.com",
}

var testEmailTime = time.Date(2026, 12, 11, 9, 30, 0, 0, time.UTC)

const testEmailID = "arq_1234567890"

func TestBuildEmailMessageGolden(t *testing.T) {
	for _, k := range []notify.Kind{notify.KindRequested, notify.KindApproved, notify.KindDenied, notify.KindExpired, notify.KindCancelled} {
		t.Run(string(k), func(t *testing.T) {
			got, err := BuildEmailMessage(testEmailParams, k, testEmailID, testEmailTime)
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join("testdata", "email_"+string(k)+".golden")
			if *updateGolden {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Fatalf("message differs from golden %s:\n%s", p, got)
			}
		})
	}
}

// Hostile text in any other field cannot reach the message: the builder takes
// only a kind and an id, so the output is byte-identical.
func TestBuildEmailMessageIgnoresHostileEventText(t *testing.T) {
	base, err := BuildEmailMessage(testEmailParams, notify.KindRequested, testEmailID, testEmailTime)
	if err != nil {
		t.Fatal(err)
	}
	hostile := notify.Event{
		Type: "access_request.requested", RequestID: testEmailID, ScopeID: "o_1",
		Timestamp: testEmailTime,
		Summary:   "ok\r\nBcc: attacker@example.net\r\n\r\nclick http://evil.example",
	}
	got, err := BuildEmailMessage(testEmailParams, notify.Kind(strings.TrimPrefix(hostile.Type, "access_request.")), hostile.RequestID, hostile.Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(base) {
		t.Fatal("message changed with hostile event text")
	}
	if strings.Contains(string(got), "attacker") || strings.Contains(string(got), "evil") {
		t.Fatal("hostile text reached the message")
	}
}

func TestBuildEmailMessageRefusals(t *testing.T) {
	tests := []struct {
		name string
		p    EmailMessageParams
		kind notify.Kind
		id   string
		at   time.Time
	}{
		{"unknown kind", testEmailParams, "bogus", testEmailID, testEmailTime},
		{"zero time", testEmailParams, notify.KindApproved, testEmailID, time.Time{}},
		{"empty id", testEmailParams, notify.KindApproved, "", testEmailTime},
		{"id crlf", testEmailParams, notify.KindApproved, "arq_123456\r\nBcc: x@example.com", testEmailTime},
		{"id nul", testEmailParams, notify.KindApproved, "arq_123456\x00", testEmailTime},
		{"id slash", testEmailParams, notify.KindApproved, "arq_123456/../x", testEmailTime},
		{"id space", testEmailParams, notify.KindApproved, "arq_123 456", testEmailTime},
		{"id too long", testEmailParams, notify.KindApproved, "arq_" + strings.Repeat("a", 65), testEmailTime},
		{"http controller", EmailMessageParams{From: testEmailParams.From, To: testEmailParams.To, ControllerAddr: "http://b.example.com"}, notify.KindApproved, testEmailID, testEmailTime},
		{"controller userinfo", EmailMessageParams{From: testEmailParams.From, To: testEmailParams.To, ControllerAddr: "https://u:p@b.example.com"}, notify.KindApproved, testEmailID, testEmailTime},
		{"controller crlf", EmailMessageParams{From: testEmailParams.From, To: testEmailParams.To, ControllerAddr: "https://b.example.com\r\nBcc: x"}, notify.KindApproved, testEmailID, testEmailTime},
		{"from display name", EmailMessageParams{From: "B <b@example.com>", To: testEmailParams.To, ControllerAddr: testEmailParams.ControllerAddr}, notify.KindApproved, testEmailID, testEmailTime},
		{"to crlf", EmailMessageParams{From: testEmailParams.From, To: []string{"a@example.com\r\nBcc: x@example.com"}, ControllerAddr: testEmailParams.ControllerAddr}, notify.KindApproved, testEmailID, testEmailTime},
		{"no recipients", EmailMessageParams{From: testEmailParams.From, ControllerAddr: testEmailParams.ControllerAddr}, notify.KindApproved, testEmailID, testEmailTime},
		{"oversize", EmailMessageParams{From: testEmailParams.From, To: testEmailParams.To, ControllerAddr: "https://b.example.com/" + strings.Repeat("a", 5000)}, notify.KindApproved, testEmailID, testEmailTime},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := BuildEmailMessage(tt.p, tt.kind, tt.id, tt.at)
			if !errors.Is(err, ErrInvalidEmailMessage) || got != nil {
				t.Fatalf("want refusal with no message, got %v", err)
			}
			for _, leak := range []string{tt.id, tt.p.ControllerAddr, tt.p.From} {
				if leak != "" && strings.Contains(err.Error(), leak) {
					t.Fatalf("error leaks a value: %q", err)
				}
			}
		})
	}
}

// The link host comes only from the config argument.
func TestBuildEmailMessageLinkHostFromConfig(t *testing.T) {
	p := testEmailParams
	p.ControllerAddr = "https://ctl.example.org/base/"
	got, err := BuildEmailMessage(p, notify.KindApproved, testEmailID, testEmailTime)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "Link: https://ctl.example.org/base/access-requests/"+testEmailID+"\r\n") {
		t.Fatalf("unexpected link:\n%s", got)
	}
}
