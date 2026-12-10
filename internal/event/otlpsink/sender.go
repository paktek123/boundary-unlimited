// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

// Package otlpsink delivers batches of event JSON to an OTLP/HTTP JSON
// collector (POST /v1/logs). It is the delivery half of the otlp event sink:
// the sink queue batches and retries, and this package encodes each batch with
// the otlpjson library and sends it over an https transport that uses the same
// egress guard as the http sink.
package otlpsink

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/paktek123/boundary-unlimited/internal/event/otlpjson"
	"github.com/paktek123/boundary-unlimited/internal/event/sinkqueue"
	"github.com/paktek123/boundary-unlimited/internal/netguard"
)

// Fixed errors. None of them echo the endpoint, a header value or an event.
var (
	ErrInvalidConfig = errors.New("otlpsink: invalid configuration")
	ErrInvalidEntry  = errors.New("otlpsink: entry is not a JSON document")
	ErrDelivery      = errors.New("otlpsink: delivery failed")
)

const (
	// DefaultTimeout bounds one request when no timeout is configured.
	DefaultTimeout = 10 * time.Second
	// MaxTimeout is the largest timeout a configuration may request.
	MaxTimeout = time.Minute
	// logsPath is the OTLP/HTTP JSON logs path appended to the configured base URL.
	logsPath = "/v1/logs"
	// severity is the OTLP severity text used for every record.
	severity = "INFO"
	// eventTypeAttr is the record attribute that carries the event type.
	eventTypeAttr = "event.type"
)

var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// Config configures a Sender.
type Config struct {
	// URL is the https collector base URL. Userinfo and fragments are refused.
	URL string
	// Headers are the resolved header values. They are never printed.
	Headers map[string]string
	// Timeout bounds one request; zero selects DefaultTimeout.
	Timeout time.Duration
	// RootCAs verifies the collector; nil uses the system roots.
	RootCAs *x509.CertPool
	// Resolver resolves the collector host; nil uses the system resolver.
	Resolver netguard.Resolver
	// AllowedCIDRs is the explicit opt-in allowlist of the guarded dialer.
	AllowedCIDRs []netip.Prefix
}

// Sender posts OTLP/HTTP JSON batches. It implements sinkqueue.Sender.
type Sender struct {
	endpoint string
	headers  map[string]string
	client   *http.Client
}

// String and GoString never print the endpoint or the header values.
func (*Sender) String() string   { return "otlpsink.Sender{redacted}" }
func (*Sender) GoString() string { return "otlpsink.Sender{redacted}" }

// New validates cfg and returns a Sender with a guarded https transport.
func New(cfg Config) (*Sender, error) {
	u, err := url.Parse(cfg.URL)
	switch {
	case err != nil || u == nil:
		return nil, fmt.Errorf("%w: url", ErrInvalidConfig)
	case u.Scheme != "https":
		return nil, fmt.Errorf("%w: url must use https", ErrInvalidConfig)
	case u.Hostname() == "", u.User != nil, u.Fragment != "", u.Opaque != "":
		return nil, fmt.Errorf("%w: url", ErrInvalidConfig)
	}
	headers := make(map[string]string, len(cfg.Headers))
	for name, value := range cfg.Headers {
		if !headerNameRe.MatchString(name) {
			return nil, fmt.Errorf("%w: header name", ErrInvalidConfig)
		}
		if value == "" || strings.ContainsAny(value, "\r\n") {
			return nil, fmt.Errorf("%w: header value", ErrInvalidConfig)
		}
		headers[name] = value
	}
	timeout := cfg.Timeout
	switch {
	case timeout < 0 || timeout > MaxTimeout:
		return nil, fmt.Errorf("%w: timeout", ErrInvalidConfig)
	case timeout == 0:
		timeout = DefaultTimeout
	}
	for _, p := range cfg.AllowedCIDRs {
		// A wildcard prefix would switch the egress guard off.
		if !p.IsValid() || p.Bits() == 0 {
			return nil, fmt.Errorf("%w: allowed cidr", ErrInvalidConfig)
		}
	}
	var res netguard.Resolver = net.DefaultResolver
	if cfg.Resolver != nil {
		res = cfg.Resolver
	}
	d := &netguard.Dialer{Resolver: res, Allow: append([]netip.Prefix(nil), cfg.AllowedCIDRs...), Timeout: timeout}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            d.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs},
		DisableKeepAlives:      true,
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &Sender{
		endpoint: strings.TrimRight(u.String(), "/") + logsPath,
		headers:  headers,
		client: &http.Client{
			Transport:     tr,
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Send encodes the batch as one OTLP logs request and posts it. Each entry
// becomes one log record whose body is the entry itself. Any non-2xx reply is
// a delivery failure, so the queue retries the batch.
func (s *Sender) Send(ctx context.Context, batch [][]byte) error {
	if len(batch) == 0 {
		return nil
	}
	records := make([]otlpjson.LogRecord, 0, len(batch))
	for _, entry := range batch {
		if !json.Valid(entry) {
			return ErrInvalidEntry
		}
		var meta struct {
			Time string `json:"time"`
			Type string `json:"type"`
		}
		// A missing or unparseable time falls back to the send time.
		when := time.Now().UTC()
		if err := json.Unmarshal(entry, &meta); err == nil {
			if t, err := time.Parse(time.RFC3339Nano, meta.Time); err == nil {
				when = t
			}
		}
		rec := otlpjson.LogRecord{Time: when, Severity: severity, Body: string(entry)}
		if meta.Type != "" {
			rec.Attributes = map[string]string{eventTypeAttr: meta.Type}
		}
		records = append(records, rec)
	}
	body, err := otlpjson.BuildLogsRequest(nil, records)
	if err != nil {
		return fmt.Errorf("%w: encode", ErrDelivery)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: request", ErrDelivery)
	}
	req.Header.Set("Content-Type", "application/json")
	for name, value := range s.headers {
		req.Header.Set(name, value)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: transport", ErrDelivery)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, otlpjson.MaxRequestBytes))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// A 4xx reply other than 408 and 429 is a permanent client error, so the
		// batch is not retried. Everything else is retried by the queue.
		if resp.StatusCode >= 400 && resp.StatusCode < 500 &&
			resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
			return fmt.Errorf("%w: status %d: %w", ErrDelivery, resp.StatusCode, sinkqueue.ErrPermanent)
		}
		return fmt.Errorf("%w: status %d", ErrDelivery, resp.StatusCode)
	}
	return nil
}
