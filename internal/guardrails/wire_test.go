// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package guardrails

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const canaryPattern = "CANARY-PATTERN-7f3a"
const canaryMessage = "CANARY-MESSAGE-9b2c"

func sampleGuardRules() []Rule {
	return []Rule{
		{
			ID:      "b-drop",
			Name:    "drop",
			ScopeID: "global",
			Match:   Match{Kind: MatchPrefix, Pattern: "DROP TABLE"},
			Action:  ActionDeny,
			Selectors: Selectors{
				TargetIDs:    []string{"ttcp_2", "ttcp_1"},
				RoleIDs:      []string{"r_b", "r_a"},
				PrincipalIDs: []string{"u_1"},
			},
			Message: "blocked",
			Enabled: true,
		},
		{
			ID:        "a-rm",
			ScopeID:   "global",
			Match:     Match{Kind: MatchRegexp, Pattern: canaryPattern},
			Action:    ActionDeny,
			Selectors: Selectors{AllTargets: true},
			Message:   canaryMessage,
			Enabled:   false,
		},
	}
}

func TestGuardrailsEncodeCanonical(t *testing.T) {
	forward := sampleGuardRules()
	reversed := []Rule{forward[1], forward[0]}
	a, err := EncodeRules(forward)
	if err != nil {
		t.Fatalf("EncodeRules: %v", err)
	}
	b, err := EncodeRules(reversed)
	if err != nil {
		t.Fatalf("EncodeRules(reversed): %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("encoding depends on input order:\n%s\n%s", a, b)
	}
	if !strings.HasPrefix(string(a), `{"version":1,`) {
		t.Fatalf("encoding does not start with the version: %s", a)
	}
}

func TestGuardrailsRoundTripByteStable(t *testing.T) {
	enc, err := EncodeRules(sampleGuardRules())
	if err != nil {
		t.Fatalf("EncodeRules: %v", err)
	}
	dec, err := DecodeRules(enc, DefaultLimits())
	if err != nil {
		t.Fatalf("DecodeRules: %v", err)
	}
	again, err := EncodeRules(dec)
	if err != nil {
		t.Fatalf("EncodeRules(decoded): %v", err)
	}
	if !bytes.Equal(enc, again) {
		t.Fatalf("round trip not byte-stable:\n%s\n%s", enc, again)
	}
	if HashRules(sampleGuardRules()) != HashRules(dec) {
		t.Fatal("hash changed across round trip")
	}
}

func TestGuardrailsDecodeRulesRejects(t *testing.T) {
	valid, err := EncodeRules(sampleGuardRules())
	if err != nil {
		t.Fatalf("EncodeRules: %v", err)
	}
	dupe := []byte(`{"version":1,"rules":[` +
		`{"id":"x","name":"","description":"","scope_id":"","match":{"kind":"prefix","pattern":"a"},"action":"deny","selectors":{"all_targets":true,"target_ids":null,"scope_ids":null,"role_ids":null,"principal_ids":null},"message":"m","enabled":true},` +
		`{"id":"x","name":"","description":"","scope_id":"","match":{"kind":"prefix","pattern":"a"},"action":"deny","selectors":{"all_targets":true,"target_ids":null,"scope_ids":null,"role_ids":null,"principal_ids":null},"message":"m","enabled":true}` +
		`]}`)

	tests := []struct {
		name    string
		in      []byte
		limits  Limits
		wantErr error
	}{
		{name: "empty", in: nil, wantErr: ErrInvalidEncoding},
		{name: "unknown top-level field", in: []byte(`{"version":1,"rules":[],"extra":true}`), wantErr: ErrInvalidEncoding},
		{name: "unknown rule field", in: []byte(`{"version":1,"rules":[{"id":"x","bogus":1}]}`), wantErr: ErrInvalidEncoding},
		{name: "unknown version", in: []byte(`{"version":2,"rules":[]}`), wantErr: ErrInvalidEncoding},
		{name: "missing version", in: []byte(`{"rules":[]}`), wantErr: ErrInvalidEncoding},
		{name: "trailing bytes", in: append(append([]byte(nil), valid...), []byte(`{}`)...), wantErr: ErrInvalidEncoding},
		{name: "trailing garbage", in: append(append([]byte(nil), valid...), []byte(`x`)...), wantErr: ErrInvalidEncoding},
		{name: "oversized", in: []byte(`{"version":1,"rules":[],"pad":"` + strings.Repeat("a", MaxWireBytes) + `"}`), wantErr: ErrInvalidEncoding},
		{name: "duplicate id", in: dupe, wantErr: ErrDuplicateRuleID},
		{name: "too many rules", in: valid, limits: Limits{MaxRules: 1}, wantErr: ErrTooManyRules},
		{name: "negative max rules", in: valid, limits: Limits{MaxRules: -1}, wantErr: ErrInvalidLimits},
		{name: "not json", in: []byte(`not json`), wantErr: ErrInvalidEncoding},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeRules(tc.in, tc.limits)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("DecodeRules err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestGuardrailsEncodeDuplicateID(t *testing.T) {
	r := sampleGuardRules()[0]
	if _, err := EncodeRules([]Rule{r, r}); !errors.Is(err, ErrDuplicateRuleID) {
		t.Fatalf("EncodeRules duplicate err = %v, want ErrDuplicateRuleID", err)
	}
}

func TestGuardrailsDecodeErrorsDoNotEchoInput(t *testing.T) {
	in := []byte(`{"version":1,"rules":[{"id":"x","match":{"pattern":"` + canaryPattern + `"},"bogus":"` + canaryMessage + `"}]}`)
	_, err := DecodeRules(in, DefaultLimits())
	if err == nil {
		t.Fatal("DecodeRules accepted an unknown field")
	}
	for _, c := range []string{canaryPattern, canaryMessage} {
		if strings.Contains(err.Error(), c) {
			t.Fatalf("error text leaks input: %q", err.Error())
		}
	}
}

func TestGuardrailsDecodedRulesStillCompile(t *testing.T) {
	enc, err := EncodeRules([]Rule{{
		ID:        "bad",
		ScopeID:   "global",
		Match:     Match{Kind: MatchRegexp, Pattern: "("},
		Action:    ActionDeny,
		Selectors: Selectors{AllTargets: true},
		Message:   "m",
		Enabled:   true,
	}})
	if err != nil {
		t.Fatalf("EncodeRules: %v", err)
	}
	dec, err := DecodeRules(enc, DefaultLimits())
	if err != nil {
		t.Fatalf("DecodeRules: %v", err)
	}
	if _, err := Compile(dec, SessionInfo{TargetID: "ttcp_1"}, DefaultLimits()); err == nil {
		t.Fatal("Compile accepted an invalid regexp from the wire; decoded rules must still be validated")
	}
}

func TestGuardrailsHashRules(t *testing.T) {
	base := sampleGuardRules()
	h := HashRules(base)
	if HashRules([]Rule{base[1], base[0]}) != h {
		t.Fatal("hash depends on rule order")
	}
	changed := sampleGuardRules()
	changed[0].Message = "different"
	if HashRules(changed) == h {
		t.Fatal("hash did not change when a message changed")
	}
}
