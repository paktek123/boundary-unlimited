// Copyright Boundary Unlimited contributors 2026
// SPDX-License-Identifier: MIT

package otlpjson

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBuildLogsRequest(t *testing.T) {
	ts := time.Unix(1700000000, 500).UTC()
	cases := []struct {
		name    string
		records []LogRecord
		wantErr error
		want    []string
	}{
		{
			name: "one record encodes time as a string and sorted attributes",
			records: []LogRecord{{
				Time: ts, Severity: "INFO", Body: "fake event",
				Attributes: map[string]string{"b": "2", "a": "1"},
			}},
			want: []string{`"timeUnixNano":"1700000000000000500"`, `"severityText":"INFO"`, `{"key":"a","value":{"stringValue":"1"}},{"key":"b","value":{"stringValue":"2"}}`},
		},
		{
			name:    "too many records refused",
			records: make([]LogRecord, MaxRecords+1),
			wantErr: ErrTooManyRecords,
		},
		{
			name:    "oversized body field refused",
			records: []LogRecord{{Body: strings.Repeat("x", maxFieldBytes+1)}},
			wantErr: ErrFieldTooLarge,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := BuildLogsRequest(map[string]string{"service.name": "boundary"}, tc.records)
			if tc.wantErr != nil {
				if err != tc.wantErr {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !json.Valid(out) {
				t.Fatalf("invalid json: %s", out)
			}
			for _, w := range tc.want {
				if !strings.Contains(string(out), w) {
					t.Fatalf("output missing %s:\n%s", w, out)
				}
			}
		})
	}
}

func TestExport(t *testing.T) {
	var gotCT string
	var gotBody []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	body := []byte(`{"resourceLogs":[]}`)

	if err := Export(context.Background(), srv.Client(), srv.URL+"/v1/logs", body); err != nil {
		t.Fatalf("export: %v", err)
	}
	if gotCT != "application/json" || string(gotBody) != string(body) {
		t.Fatalf("collector got ct=%q body=%q", gotCT, gotBody)
	}

	cases := []struct {
		name     string
		client   *http.Client
		endpoint string
		want     error
	}{
		{name: "nil client", client: nil, endpoint: srv.URL, want: ErrNoClient},
		{name: "plain http refused", client: srv.Client(), endpoint: "http://collector.example.invalid/v1/logs", want: ErrEndpoint},
		{name: "credentials in url refused", client: srv.Client(), endpoint: "https://user:pass@collector.example.invalid/v1/logs", want: ErrEndpoint},
		{name: "unverified tls refused", client: &http.Client{}, endpoint: srv.URL, want: nil}, // checked below
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Export(context.Background(), tc.client, tc.endpoint, body)
			if tc.want == nil {
				if err == nil {
					t.Fatal("expected TLS verification failure")
				}
				return
			}
			if err != tc.want {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestExportCollectorRejectionIsFixed(t *testing.T) {
	const secretEcho = "fake-collector-echo-value"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(secretEcho))
	}))
	defer srv.Close()
	err := Export(context.Background(), srv.Client(), srv.URL, []byte("{}"))
	if err != ErrCollectorReply {
		t.Fatalf("err = %v, want ErrCollectorReply", err)
	}
	if strings.Contains(err.Error(), secretEcho) {
		t.Fatal("error echoed collector reply body")
	}
}
