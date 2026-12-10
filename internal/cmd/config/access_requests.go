// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"sort"
	"time"

	"github.com/hashicorp/hcl"
	"github.com/hashicorp/hcl/hcl/ast"
)

// AccessRequestsConfig is the parsed `access_requests { ... }` stanza. It is
// disabled unless enabled is set explicitly; when disabled nothing is built and
// the access-request API stays unregistered.
type AccessRequestsConfig struct {
	Enabled bool
	// MaxTTL caps the approved access duration. Required and positive when
	// Enabled is true.
	MaxTTL time.Duration
}

// maxAccessRequestsTTL is the hard ceiling for access_requests.max_ttl. A larger
// value is a configuration error at startup; it is never clamped. The ceiling is
// set by the security reviewer decision on issue #322.
const maxAccessRequestsTTL = 7 * 24 * time.Hour

// accessRequestsKeys are the only keys the stanza accepts. default_ttl and
// require_justification are recognised but rejected: no approval code enforces
// them yet, and accepting a setting that does nothing would give false
// assurance (enforcement-first).
var accessRequestsKeys = map[string]bool{
	"enabled": true, "max_ttl": true, "default_ttl": true, "require_justification": true,
}

// accessRequestsUnsupported are keys that parse but are not enforced yet.
var accessRequestsUnsupported = map[string]bool{
	"default_ttl": true, "require_justification": true,
}

// parseAccessRequests parses the optional `access_requests { ... }` block.
// It returns nil when the block is absent.
func parseAccessRequests(root *ast.ObjectList) (*AccessRequestsConfig, error) {
	items := root.Filter("access_requests").Items
	switch len(items) {
	case 0:
		return nil, nil
	case 1:
	default:
		return nil, fmt.Errorf("too many access_requests blocks (max 1, got %d)", len(items))
	}
	obj, ok := items[0].Val.(*ast.ObjectType)
	if !ok {
		return nil, fmt.Errorf("access_requests is not a block")
	}
	var unknown, unsupported []string
	for _, kv := range obj.List.Items {
		k := "?"
		if len(kv.Keys) > 0 {
			k = fmt.Sprint(kv.Keys[0].Token.Value())
		}
		switch {
		case len(kv.Keys) != 1 || !accessRequestsKeys[k]:
			unknown = append(unknown, k)
		case accessRequestsUnsupported[k]:
			unsupported = append(unsupported, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("access_requests: unknown keys %v", unknown)
	}
	if len(unsupported) > 0 {
		sort.Strings(unsupported)
		return nil, fmt.Errorf("access_requests: keys %v are not yet supported (no enforcement exists)", unsupported)
	}
	var raw struct {
		Enabled bool   `hcl:"enabled"`
		MaxTTL  string `hcl:"max_ttl"`
	}
	if err := hcl.DecodeObject(&raw, items[0].Val); err != nil {
		return nil, fmt.Errorf("access_requests: invalid block: %w", err)
	}
	cfg := &AccessRequestsConfig{Enabled: raw.Enabled}
	if raw.MaxTTL != "" {
		d, err := time.ParseDuration(raw.MaxTTL)
		if err != nil {
			return nil, fmt.Errorf("access_requests: max_ttl is not a valid duration")
		}
		if d <= 0 {
			return nil, fmt.Errorf("access_requests: max_ttl must be greater than zero")
		}
		if d > maxAccessRequestsTTL {
			return nil, fmt.Errorf("access_requests: max_ttl must not exceed %s", maxAccessRequestsTTL)
		}
		cfg.MaxTTL = d
	}
	if cfg.Enabled && cfg.MaxTTL == 0 {
		return nil, fmt.Errorf("access_requests: max_ttl is required when enabled")
	}
	return cfg, nil
}
