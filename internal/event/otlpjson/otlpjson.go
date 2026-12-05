// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

// Package otlpjson encodes log records as an OTLP/HTTP JSON
// ExportLogsServiceRequest and posts it to a collector over verified TLS. It
// is a library only: nothing registers it as an event sink yet.
package otlpjson

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"
)

const (
	// MaxRecords bounds the number of log records in one request.
	MaxRecords = 1000
	// MaxRequestBytes bounds the encoded request body.
	MaxRequestBytes = 4 << 20
	// maxFieldBytes bounds each string value.
	maxFieldBytes = 8 << 10
)

// LogRecord is one log entry. Values are copied into the request as given;
// the caller must not pass secrets or free text it has not already accepted
// for export.
type LogRecord struct {
	Time       time.Time
	Severity   string
	Body       string
	Attributes map[string]string
}

// Fixed errors. They never echo record or endpoint contents.
var (
	ErrTooManyRecords = errors.New("otlpjson: too many log records")
	ErrFieldTooLarge  = errors.New("otlpjson: field is too large")
	ErrRequestTooBig  = errors.New("otlpjson: request body is too large")
	ErrEndpoint       = errors.New("otlpjson: endpoint must be an https URL without credentials")
	ErrNoClient       = errors.New("otlpjson: an http client is required")
	ErrCollectorReply = errors.New("otlpjson: collector did not accept the export")
)

type keyValue struct {
	Key   string   `json:"key"`
	Value anyValue `json:"value"`
}

type anyValue struct {
	StringValue string `json:"stringValue"`
}

type logRecordJSON struct {
	TimeUnixNano string     `json:"timeUnixNano"`
	SeverityText string     `json:"severityText,omitempty"`
	Body         anyValue   `json:"body"`
	Attributes   []keyValue `json:"attributes,omitempty"`
}

type scopeLogs struct {
	Scope      scope           `json:"scope"`
	LogRecords []logRecordJSON `json:"logRecords"`
}

type scope struct {
	Name string `json:"name"`
}

type resourceLogs struct {
	Resource  resource    `json:"resource"`
	ScopeLogs []scopeLogs `json:"scopeLogs"`
}

type resource struct {
	Attributes []keyValue `json:"attributes,omitempty"`
}

type exportLogsServiceRequest struct {
	ResourceLogs []resourceLogs `json:"resourceLogs"`
}

// BuildLogsRequest encodes records as an OTLP/JSON ExportLogsServiceRequest
// with one resource (resourceAttrs) and one scope named "boundary". Map keys
// are sorted so the output is deterministic.
func BuildLogsRequest(resourceAttrs map[string]string, records []LogRecord) ([]byte, error) {
	if len(records) > MaxRecords {
		return nil, ErrTooManyRecords
	}
	recs := make([]logRecordJSON, 0, len(records))
	for _, r := range records {
		if len(r.Severity) > maxFieldBytes || len(r.Body) > maxFieldBytes {
			return nil, ErrFieldTooLarge
		}
		for k, v := range r.Attributes {
			if len(k) > maxFieldBytes || len(v) > maxFieldBytes {
				return nil, ErrFieldTooLarge
			}
		}
		recs = append(recs, logRecordJSON{
			TimeUnixNano: strconv.FormatInt(r.Time.UnixNano(), 10),
			SeverityText: r.Severity,
			Body:         anyValue{StringValue: r.Body},
			Attributes:   sortedKeyValues(r.Attributes),
		})
	}
	req := exportLogsServiceRequest{
		ResourceLogs: []resourceLogs{{
			Resource:  resource{Attributes: sortedKeyValues(resourceAttrs)},
			ScopeLogs: []scopeLogs{{Scope: scope{Name: "boundary"}, LogRecords: recs}},
		}},
	}
	out, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("otlpjson: encode: %w", err)
	}
	if len(out) > MaxRequestBytes {
		return nil, ErrRequestTooBig
	}
	return out, nil
}

func sortedKeyValues(m map[string]string) []keyValue {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]keyValue, 0, len(keys))
	for _, k := range keys {
		out = append(out, keyValue{Key: k, Value: anyValue{StringValue: m[k]}})
	}
	return out
}

// Export posts body to endpoint, which must be an https URL with no user
// information. The client must verify TLS (the caller supplies it). Any
// non-2xx reply fails with a fixed error that does not echo the reply body.
func Export(ctx context.Context, client *http.Client, endpoint string, body []byte) error {
	if client == nil {
		return ErrNoClient
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return ErrEndpoint
	}
	if len(body) > MaxRequestBytes {
		return ErrRequestTooBig
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("otlpjson: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("otlpjson: send: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxRequestBytes))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return ErrCollectorReply
	}
	return nil
}
