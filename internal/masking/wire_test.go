// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package masking

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const canaryPattern = "CANARY-PATTERN-7f3a"
const canaryReplacement = "CANARY-REPLACEMENT-9b2c"

func sampleRules() []Rule {
	return []Rule{
		{
			ID:          "b-email",
			Name:        "email",
			ScopeID:     "global",
			Detector:    KindEmail,
			Replacement: "[X]",
			AppliesTo: Selectors{
				TargetIDs:    []string{"ttcp_2", "ttcp_1"},
				RoleIDs:      []string{"r_b", "r_a"},
				PrincipalIDs: []string{"u_1"},
			},
			Enabled: true,
		},
		{
			ID:       "a-regex",
			ScopeID:  "global",
			Detector: KindRegex,
			Regex:    canaryPattern,
			// Replacement carries canary text so the error canary below can
			// check that the decode path never echoes it.
			Replacement: canaryReplacement,
			AppliesTo:   Selectors{AllTargets: true},
			Enabled:     false,
		},
	}
}

func TestEncodeRulesCanonical(t *testing.T) {
	forward := sampleRules()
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

func TestRoundTripByteStable(t *testing.T) {
	enc, err := EncodeRules(sampleRules())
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
	if HashRules(sampleRules()) != HashRules(dec) {
		t.Fatalf("hash changed across round trip")
	}
}

func TestDecodeRulesRejects(t *testing.T) {
	valid, err := EncodeRules(sampleRules())
	if err != nil {
		t.Fatalf("EncodeRules: %v", err)
	}
	dupe := []byte(`{"version":1,"rules":[` +
		`{"id":"x","name":"","description":"","scope_id":"","detector":"email","regex":"","replacement":"","applies_to":{"all_targets":true,"target_ids":null,"scope_ids":null,"role_ids":null,"principal_ids":null},"enabled":true},` +
		`{"id":"x","name":"","description":"","scope_id":"","detector":"email","regex":"","replacement":"","applies_to":{"all_targets":true,"target_ids":null,"scope_ids":null,"role_ids":null,"principal_ids":null},"enabled":true}` +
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

func TestEncodeRulesDuplicateID(t *testing.T) {
	r := sampleRules()[0]
	if _, err := EncodeRules([]Rule{r, r}); !errors.Is(err, ErrDuplicateRuleID) {
		t.Fatalf("EncodeRules duplicate err = %v, want ErrDuplicateRuleID", err)
	}
}

func TestDecodeErrorsDoNotEchoInput(t *testing.T) {
	// A malformed document that contains canary pattern text must not come
	// back inside the error.
	in := []byte(`{"version":1,"rules":[{"id":"x","regex":"` + canaryPattern + `","bogus":"` + canaryReplacement + `"}]}`)
	_, err := DecodeRules(in, DefaultLimits())
	if err == nil {
		t.Fatal("DecodeRules accepted an unknown field")
	}
	for _, c := range []string{canaryPattern, canaryReplacement} {
		if strings.Contains(err.Error(), c) {
			t.Fatalf("error text leaks input: %q", err.Error())
		}
	}
}

func TestDecodedRulesStillCompile(t *testing.T) {
	enc, err := EncodeRules([]Rule{{
		ID:       "bad",
		ScopeID:  "global",
		Detector: KindRegex,
		Regex:    "(",
		AppliesTo: Selectors{
			AllTargets: true,
		},
		Enabled: true,
	}})
	if err != nil {
		t.Fatalf("EncodeRules: %v", err)
	}
	dec, err := DecodeRules(enc, DefaultLimits())
	if err != nil {
		t.Fatalf("DecodeRules: %v", err)
	}
	if _, err := Compile(dec, SessionInfo{TargetID: "ttcp_1"}, DefaultLimits()); err == nil {
		t.Fatal("Compile accepted an invalid regex from the wire; decoded rules must still be validated")
	}
}

func TestHashRules(t *testing.T) {
	base := sampleRules()
	h := HashRules(base)
	if len(h) != 64 {
		t.Fatalf("hash length = %d, want 64", len(h))
	}
	// Order independent.
	if HashRules([]Rule{base[1], base[0]}) != h {
		t.Fatal("hash depends on rule order")
	}
	// Selector list order independent.
	swapped := sampleRules()
	swapped[0].AppliesTo.TargetIDs = []string{"ttcp_1", "ttcp_2"}
	if HashRules(swapped) != h {
		t.Fatal("hash depends on selector order")
	}
	// Enforcement-relevant change alters the hash.
	changed := sampleRules()
	changed[1].Enabled = true
	if HashRules(changed) == h {
		t.Fatal("hash did not change when enabled changed")
	}
	// Name and description are excluded, as in guardrails.
	renamed := sampleRules()
	renamed[0].Name = "other"
	renamed[0].Description = "other"
	if HashRules(renamed) != h {
		t.Fatal("hash changed on name or description")
	}
}
