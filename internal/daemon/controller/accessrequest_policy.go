// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package controller

import (
	"errors"
	"time"

	"github.com/paktek123/boundary-unlimited/internal/accessrequest"
)

// newAccessRequestPolicy builds the approval policy from the access_requests
// stanza values. It returns ok=false when the feature is disabled, in which
// case nothing is built and the access-request API stays unregistered.
func newAccessRequestPolicy(enabled bool, maxTTL time.Duration) (accessrequest.ApprovalPolicy, bool, error) {
	if !enabled {
		return accessrequest.ApprovalPolicy{}, false, nil
	}
	if maxTTL <= 0 {
		return accessrequest.ApprovalPolicy{}, false, errors.New("controller: access request max ttl must be greater than zero")
	}
	return accessrequest.ApprovalPolicy{MaxTTL: maxTTL}, true, nil
}
