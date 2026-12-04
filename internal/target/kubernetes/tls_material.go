// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package kubernetes

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"net"
	"strings"

	"github.com/hashicorp/boundary/internal/errors"
)

const (
	// maxCACertificateBytes caps the stored CA bundle (64 KiB).
	maxCACertificateBytes = 64 * 1024
	// maxTLSServerNameLength is the longest DNS name (RFC 1035).
	maxTLSServerNameLength = 253
	// maxDNSLabelLength is the longest DNS label (RFC 1035).
	maxDNSLabelLength = 63
)

// validateCACertificate checks that ca is a non-empty PEM bundle made only of
// X.509 CERTIFICATE blocks that parse. Private keys, other PEM block types and
// trailing non-PEM data are refused, so no secret can be stored as the trust
// anchor. The bundle holds public certificates only.
func validateCACertificate(ctx context.Context, ca string) error {
	const op = "kubernetes.validateCACertificate"
	if ca == "" {
		return errors.New(ctx, errors.InvalidParameter, op, "ca certificate is empty")
	}
	if len(ca) > maxCACertificateBytes {
		return errors.New(ctx, errors.InvalidParameter, op, "ca certificate exceeds 64 KiB")
	}
	rest := []byte(ca)
	count := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return errors.New(ctx, errors.InvalidParameter, op, "ca certificate must contain only CERTIFICATE blocks")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return errors.New(ctx, errors.InvalidParameter, op, "ca certificate block does not parse as X.509")
		}
		count++
	}
	if count == 0 {
		return errors.New(ctx, errors.InvalidParameter, op, "ca certificate contains no PEM certificate")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return errors.New(ctx, errors.InvalidParameter, op, "ca certificate contains data outside PEM blocks")
	}
	return nil
}

// ValidateTLSServerName checks a stored tls server name with the same rules
// applied when a target is written.
func ValidateTLSServerName(ctx context.Context, name string) error {
	return validateTLSServerName(ctx, name)
}

// validateTLSServerName checks that name is a plain DNS name (no scheme, port,
// wildcard, IP literal or whitespace) that a TLS certificate can be verified
// against.
func validateTLSServerName(ctx context.Context, name string) error {
	const op = "kubernetes.validateTLSServerName"
	fail := func(msg string) error {
		return errors.New(ctx, errors.InvalidParameter, op, msg)
	}
	if name == "" {
		return fail("tls server name is empty")
	}
	if len(name) > maxTLSServerNameLength {
		return fail("tls server name is longer than 253 characters")
	}
	if net.ParseIP(name) != nil {
		return fail("tls server name must not be an IP literal")
	}
	labels := strings.Split(name, ".")
	if allNumeric(labels[len(labels)-1]) {
		// A dotted-quad such as 10.0.0.5 is an IPv4 literal even though every
		// label is a valid DNS label.
		return fail("tls server name must not end in an all-numeric label")
	}
	for _, label := range labels {
		switch {
		case label == "":
			return fail("tls server name has an empty label")
		case len(label) > maxDNSLabelLength:
			return fail("tls server name has a label longer than 63 characters")
		case label[0] == '-' || label[len(label)-1] == '-':
			return fail("tls server name label starts or ends with a hyphen")
		}
		for _, c := range label {
			isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			isDigit := c >= '0' && c <= '9'
			if !isLetter && !isDigit && c != '-' {
				return fail("tls server name contains a character that is not allowed in a DNS name")
			}
		}
	}
	return nil
}

// allNumeric reports whether s is non-empty and made only of ASCII digits.
func allNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
