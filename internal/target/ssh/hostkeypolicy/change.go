// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package hostkeypolicy

import (
	stdctx "context"
	"sort"

	"github.com/paktek123/boundary-unlimited/internal/errors"
	"golang.org/x/crypto/ssh"
)

// Change describes a host key policy change for an audit event. It carries the
// target id and SHA-256 fingerprints only: never a key body, a comment or any
// free text from the policy. The actor comes from the request context of the
// caller that emits the event. Nothing emits it yet (#446 slice c is library
// only); the API handler that accepts the policy is a separate slice.
type Change struct {
	TargetID     string   `json:"target_id"`
	PreviousKeys []string `json:"previous_host_key_fingerprints"`
	NewKeys      []string `json:"new_host_key_fingerprints"`
	PreviousCAs  []string `json:"previous_host_ca_fingerprints"`
	NewCAs       []string `json:"new_host_ca_fingerprints"`
}

// Fingerprints returns the sorted, de-duplicated SHA-256 fingerprints of the
// authorized_keys style entries. Every entry is vetted with the same rules as
// the validators, so an entry that would be refused is refused here too. The
// returned error never contains key material.
func Fingerprints(entries []string) ([]string, error) {
	const op = "hostkeypolicy.Fingerprints"
	seen := make(map[string]struct{}, len(entries))
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		pub, err := parseEntry(e)
		if err != nil {
			return nil, errors.New(stdctx.Background(), errors.InvalidParameter, op, err.Error())
		}
		fp := ssh.FingerprintSHA256(pub)
		if _, ok := seen[fp]; ok {
			continue
		}
		seen[fp] = struct{}{}
		out = append(out, fp)
	}
	sort.Strings(out)
	return out, nil
}

// NewChange builds the audit payload for a policy change from the previous and
// the new policy. It reports false, and no Change, when the policy is
// unchanged (same keys and same CAs by fingerprint, in any order), so an update
// that does not change the policy emits no event.
func NewChange(targetID string, prevKeys, prevCAs, newKeys, newCAs []string) (*Change, bool, error) {
	const op = "hostkeypolicy.NewChange"
	if targetID == "" {
		return nil, false, errors.New(stdctx.Background(), errors.InvalidParameter, op, "missing target id")
	}
	c := &Change{TargetID: targetID}
	var err error
	if c.PreviousKeys, err = Fingerprints(prevKeys); err != nil {
		return nil, false, err
	}
	if c.PreviousCAs, err = Fingerprints(prevCAs); err != nil {
		return nil, false, err
	}
	if c.NewKeys, err = Fingerprints(newKeys); err != nil {
		return nil, false, err
	}
	if c.NewCAs, err = Fingerprints(newCAs); err != nil {
		return nil, false, err
	}
	if equalStrings(c.PreviousKeys, c.NewKeys) && equalStrings(c.PreviousCAs, c.NewCAs) {
		return nil, false, nil
	}
	return c, true, nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
