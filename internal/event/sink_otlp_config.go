// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package event

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"time"
)

// ErrOTLPSinkNotSupported is returned for every valid otlp sink configuration
// until a delivery factory for the OTLP/HTTP JSON exporter is registered.
// Accepting the configuration without delivering events would give a false
// sense of audit streaming (enforcement-first), so the configuration fails
// closed.
var ErrOTLPSinkNotSupported = errors.New("otlp sink: not yet supported: no delivery is wired")

const (
	otlpMaxHeaders       = 16
	otlpMaxHeaderNameLen = 128
	otlpMaxSecretRefLen  = 512
	otlpMinBatchSize     = 1
	otlpMaxBatchSize     = 1000
	otlpMinTimeout       = time.Second
	otlpMaxTimeout       = time.Minute
)

var otlpHeaderNameRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// OTLPSinkTypeConfig configures an OTLP/HTTP JSON event sink (POST to the
// /v1/logs path of the collector). Only https endpoints are accepted. Header
// values are secret references (env:// or file://), never inline values, and
// are never printed.
type OTLPSinkTypeConfig struct {
	URL               string            `hcl:"url"`                // https collector base URL
	Headers           map[string]string `hcl:"headers"`            // header name to env:// or file:// secret reference
	BatchSize         int               `hcl:"batch_size"`         // records per request, 0 for the default
	Timeout           string            `hcl:"timeout"`            // request timeout such as "10s", empty for the default
	DeliveryGuarantee string            `hcl:"delivery_guarantee"` // only best-effort is accepted
}

// Redaction: the url, header references and every other field are never
// printed.
func (OTLPSinkTypeConfig) String() string   { return "event.OTLPSinkTypeConfig{redacted}" }
func (OTLPSinkTypeConfig) GoString() string { return "event.OTLPSinkTypeConfig{redacted}" }

// Validate strictly validates the otlp sink configuration. Errors never echo
// the url or any header reference.
func (c *OTLPSinkTypeConfig) Validate() error {
	const op = "event.(OTLPSinkTypeConfig).Validate"
	if c == nil {
		return fmt.Errorf(`%s: missing "otlp" block: %w`, op, ErrInvalidParameter)
	}
	u, err := url.Parse(c.URL)
	switch {
	case err != nil || u == nil || u.Hostname() == "":
		return netSinkErr("otlp url is not a valid absolute url")
	case u.Scheme != "https":
		return netSinkErr("otlp url must use https")
	case u.User != nil:
		return netSinkErr("otlp url must not contain userinfo")
	case u.Fragment != "" || u.Opaque != "":
		return netSinkErr("otlp url must not contain a fragment")
	}
	if len(c.Headers) > otlpMaxHeaders {
		return netSinkErr(fmt.Sprintf("otlp headers must not exceed %d entries", otlpMaxHeaders))
	}
	for name, ref := range c.Headers {
		if len(name) == 0 || len(name) > otlpMaxHeaderNameLen || !otlpHeaderNameRe.MatchString(name) {
			return netSinkErr("otlp header name is invalid")
		}
		if len(ref) > otlpMaxSecretRefLen {
			return netSinkErr(fmt.Sprintf("otlp header %q reference is too long", name))
		}
		if err := validateSecretRef(fmt.Sprintf("otlp header %q", name), ref); err != nil {
			return err
		}
	}
	if c.BatchSize != 0 && (c.BatchSize < otlpMinBatchSize || c.BatchSize > otlpMaxBatchSize) {
		return netSinkErr(fmt.Sprintf("otlp batch_size must be between %d and %d", otlpMinBatchSize, otlpMaxBatchSize))
	}
	if c.Timeout != "" {
		d, err := time.ParseDuration(c.Timeout)
		if err != nil {
			return netSinkErr("otlp timeout is not a valid duration")
		}
		if d < otlpMinTimeout || d > otlpMaxTimeout {
			return netSinkErr(fmt.Sprintf("otlp timeout must be between %s and %s", otlpMinTimeout, otlpMaxTimeout))
		}
	}
	return validateNetworkDelivery(c.DeliveryGuarantee)
}
