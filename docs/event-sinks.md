# SIEM event sink transports (http, syslog and otlp)

Refs #54, #55, #56, #57.

Three transport libraries stream audit events to a SIEM. The `http`, `syslog`
and `otlp` sink types are delivered: the config parser validates them strictly,
`event.NewEventer` builds the bounded, best-effort pipeline of `internal/event/netsink` through the
registered network sink factory (linked into `cmd/boundary`), and
`Eventer.FlushNodes` drains the queues at shutdown. The wiring is fail closed:
if no factory is registered, or building a sink fails (for example the secret
reference cannot be resolved), the configuration is refused with
`event.ErrNetworkSinkNotSupported` or a startup error instead of silently
dropping audit data. This page documents what the libraries enforce.

All three implement `sinkqueue.Sender` and deliver best-effort batches. Errors never
contain entry contents, URLs, tokens or response bodies.

## `internal/event/httpsink` (Splunk HEC and generic JSON webhook)

| Property | Behaviour |
|---|---|
| Scheme | `https` only; no userinfo, fragment or opaque URL |
| TLS | minimum 1.2; no option to skip verification; system roots unless `RootCAs` is set |
| Redirects / proxy | never followed; no proxy from the environment |
| Dialing | `netguard.Dialer`: loopback, private, link-local and metadata addresses are refused unless explicitly allow-listed with `AllowedCIDRs` |
| Token | at least 8 printable ASCII bytes; never printed (`String`/`GoString` are redacted) |
| Timeout | default 10s, maximum 60s |
| Body | at most 8 MiB; the response read is bounded to 4 KiB |
| `hec` format | body is one `{"event":<entry>}` object per entry, `Authorization: Splunk <token>` |
| `json` format | body is a JSON array of the entries, `Authorization: Bearer <token>` |

## `internal/event/syslogsink` (RFC 5424 over UDP, TCP or TLS)

Entries are framed by `internal/event/syslogfmt`: a datagram for UDP, an
octet-counted frame for TCP and TLS.

| Property | Behaviour |
|---|---|
| Networks | `udp`, `tcp`, `tls` |
| Address | `host:port`, both required |
| TLS | minimum 1.2 and fixed; no option to skip verification; optional `RootCAs`, `ServerName` and client certificate (mutual TLS) |
| TLS options on `udp`/`tcp` | rejected as invalid configuration |
| Timeouts | dial and write default to 5s; negative values are invalid |

## `internal/event/otlpjson` (OTLP/HTTP JSON encoder and exporter)

`internal/event/otlpjson` is a library. It encodes log records as an OTLP/HTTP
JSON `ExportLogsServiceRequest` (string nanosecond timestamps, sorted
attributes, bounded record count and size) and posts it to a collector.

- It posts over TLS only. Plain `http://` endpoints, URLs that carry
  credentials and a nil client are refused.
- A non-2xx reply is returned as a fixed error. The error does not echo the
  collector's response body.

The `otlp` sink uses this encoder through `internal/event/otlpsink`, described below.

## `internal/event/otlpsink` (OTLP/HTTP JSON sink)

`internal/event/otlpsink` is the delivery half of the `otlp` sink. It is
registered through the same network sink factory as `http` and `syslog`.

- Each batch becomes one `ExportLogsServiceRequest` posted to `<url>/v1/logs`.
  Every event is one log record: the body is the full event JSON, the severity
  is `INFO`, the timestamp comes from the event's `time` (send time if it is
  missing), and `event.type` carries the event type.
- The configured headers are sent on every request. Their values are secret
  references (`env://` or `file://`), resolved when the sink is built, and never
  printed or logged.
- Batches are sent by the sink queue, which batches and retries. A 5xx,
  408 or 429 reply or a transport failure is retried, then the batch is dropped
  and counted. Other 4xx replies (for example rejected credentials) are not
  retried, and the batch is dropped and counted.
- Only https is used, through the same guarded dialer as the `http` sink.
  Collectors on private, loopback or link-local addresses are refused. The
  `otlp` block has no `allow_private_cidrs` option, so the collector must have
  a publicly resolvable hostname.

Example collector receiver (OTLP/HTTP with TLS):

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
        tls:
          cert_file: /etc/otel/server.crt
          key_file: /etc/otel/server.key
```

## Delivery semantics: best-effort only

Network sinks are **best-effort** and can never satisfy `delivery_guarantee =
enforced`; only the file sink keeps that guarantee. The queue in front of a
network sink (`internal/event/sinkqueue`) is bounded in entries and bytes:

- a best-effort producer is never blocked; when the queue is full the oldest
  entries are dropped and counted (`Dropped`), and a batch whose retries are
  exhausted is dropped and counted;
- an `enforced` queue instead returns `ErrQueueFull` and becomes permanently
  failed when retries are exhausted, so the caller can stop rather than lose
  audit events silently (this mode is not used for network sinks);
- `Close` returns an error wrapping `ErrDropped` when anything was ever lost.

## Configuration rules

`internal/event` parses `type = "http"`, `type = "syslog"` and `type = "otlp"` with an
`http { ... }`, `syslog { ... }` or `otlp { ... }` block and validates it strictly
(`sink_network_config.go`, `sink_otlp_config.go`).
Without a registered delivery factory a valid block is refused with "not yet
supported". The rules it applies (security decision on #55):

- `http`: `url` (https only, no userinfo), `token` as `env://NAME` or an
  absolute `file://` reference (inline tokens refused), `format` of `hec` or
  `json`;
- `syslog`: `address` as `host:port`; `network` defaults to `tls`; `tcp` and
  `udp` need `insecure_plaintext = true`; `ca_file`, `client_cert_file` and
  `client_key_file` are absolute `file://` references, valid only with `tls`;
- `otlp`: `url` (https only, no userinfo or fragment); `headers` as a map of
  header name (`[A-Za-z0-9-]+`, at most 16 headers) to a secret reference, with
  inline values refused; `batch_size` from 1 to 1000 (default 100); `timeout`
  from `1s` to `1m` (default `10s`); `delivery_guarantee` best-effort only.
- both `http` and `syslog`: `allow_private_cidrs` is the explicit per-sink allow-list for private
  destinations (default empty; `0.0.0.0/0` and `::/0` refused),
  `delivery_guarantee = enforced` refused, unknown keys such as `skip_verify`
  fail the load, and errors never contain the URL, address or secret
  reference.

Example:

```hcl
events {
  sink {
    name        = "otlp-collector"
    event_types = ["audit"]
    format      = "cloudevents-json"
    type        = "otlp"
    otlp {
      url        = "https://otel-collector.example.com:4318"
      headers    = { "Authorization" = "env://OTLP_TOKEN" }
      batch_size = 100
      timeout    = "10s"
    }
  }
}
```

Delivery is best-effort: entries still queued when the process is killed
(rather than shut down normally) are lost. Still to come: the rate-limited
counts-only system event for drops.
