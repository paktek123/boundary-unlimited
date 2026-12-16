// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package hostkeypolicy

import (
	stdctx "context"
	"fmt"

	"github.com/hashicorp/boundary/internal/errors"
	"golang.org/x/crypto/ssh"
)

// RequireForFeatures implements the mandatory rule of the security decision
// on #347 and #364: an ssh target with credential injection or session
// recording turned on must carry a valid host key policy (pinned keys and/or
// host CAs; there is no trust-on-first-use and no other source). When
// featuresEnabled is false the policy is optional but, when present, must still
// be valid. When featuresEnabled is true an empty policy, a policy with too
// many entries or any invalid entry is refused.
//
// Errors are fixed text plus entry positions and fingerprints from the
// validators; they never contain the key bytes. It is pure validation and is
// not called by the API handler yet, so nothing is enforced by it today.
func RequireForFeatures(featuresEnabled bool, keys, cas []string) error {
	const op = "hostkeypolicy.RequireForFeatures"
	total := len(keys) + len(cas)
	if total == 0 {
		if featuresEnabled {
			return errors.New(stdctx.Background(), errors.InvalidParameter, op,
				"a host key policy is required when credential injection or session recording is enabled")
		}
		return nil
	}
	if total > MaxHostKeys {
		return errors.New(stdctx.Background(), errors.InvalidParameter, op,
			fmt.Sprintf("too many host key policy entries: %d (max %d)", total, MaxHostKeys))
	}
	if err := ValidateHostKeys(keys); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(cas))
	for i, ca := range cas {
		if err := ValidateHostCA(ca); err != nil {
			return err
		}
		pub, err := parseEntry(ca)
		if err != nil {
			return err
		}
		fp := ssh.FingerprintSHA256(pub)
		if _, dup := seen[fp]; dup {
			return errors.New(stdctx.Background(), errors.InvalidParameter, op, fmt.Sprintf("host ca %d: duplicate ca %s", i, fp))
		}
		seen[fp] = struct{}{}
	}
	return nil
}
