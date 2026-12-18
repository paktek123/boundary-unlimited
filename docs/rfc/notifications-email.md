# RFC: Email (SMTP) sender for approval notifications

Status: Draft (security decision recorded, no code)  
Tracking: issue #476, epic #90  
Implemented by: nothing. `type = "email"` is **not yet supported** and is still
rejected by the `notifier` stanza.

## Summary

The notifier has webhook, Slack and Teams senders (`docs/notifier.md`). Google
Cloud PAM emails approvers, requesters and administrators by event, and
Teleport offers an email access-request plugin. This RFC defines an SMTP sender
type `email` for the same access-request events, under the security decision
recorded on #476 ("Security decision (security reviewer)", option 1, hardened).
This RFC adds no code, API, CLI or configuration key.

## Design

- **Configuration.** Only the static `notifier` HCL stanza, new type `email`.
  No API, CLI or database configuration of email destinations.
- **Destination.** Operator-configured SMTP `host` and `port` (1-65535), `from`,
  `to` (at most 10), `tls_mode`, optional `username`, `password` reference and
  the controller public address used for links.
- **Delivery.** Best-effort through the existing fan-out. A failure never changes
  request state.
- **Event filter.** Works with the per-destination kind filter (#474).

## Security decisions

These are the required safeguards from the security decision on #476. Every
implementation issue must carry all of them.

1. Config only through the static `notifier` stanza; the type stays rejected with
   "not yet supported" until the enforcing sender code lands.
2. Transport: implicit TLS or STARTTLS, chosen by an explicit
   `tls_mode = "implicit" | "starttls"` with no default and no "none". Plaintext
   is never accepted, not even to localhost. If STARTTLS is not advertised or the
   upgrade fails, abort before credentials or mail are sent. TLS 1.2 minimum,
   system roots, certificate and hostname verification against the configured
   host name. No `skip_verify`, no custom CA, no min-version override, no TLS
   state from the environment.
3. Authentication only after TLS. Username is plain config; the password is only
   an `env://NAME` or absolute `file://` reference resolved at startup. Inline
   passwords are rejected. The webhook minimum secret length does not apply: the
   relay authenticates the password and real SMTP app passwords can be short. PLAIN/LOGIN are
   allowed only because TLS is mandatory. The password never appears in
   String/GoString/Format output, logs, errors or events. Omitting `username`
   (a trusted relay that needs no authentication) is allowed, but TLS is still
   required: there is no no-TLS, no-auth mode.
4. Dialing only through `netguard.Dialer` (loopback, private, link-local and
   metadata destinations refused; no proxy; the explicit allow-list is the only
   override). Dial the address that passed the guard and verify the certificate
   against the configured host name, not the IP. Host is a DNS name or public IP
   literal without userinfo.
5. `from` and `to` come from operator config only, never from request text, user
   records or API input. Parse with `net/mail`, accept bare `addr-spec` only (no
   display names, groups or comments), reject control characters, CR, LF, NUL and
   whitespace, cap address length at 254 octets and recipients at 10, deduplicate,
   use per-recipient RCPT, and put no request-derived data in any header.
6. Content: fixed templates compiled into the binary. Fixed headers (From, To,
   Subject, Date, Message-ID, MIME-Version, Content-Type `text/plain;
   charset=utf-8`, Content-Transfer-Encoding). Subject is a constant per event
   kind. The body holds only the event kind, the request id and a link built from
   the operator-configured controller address plus a fixed path and the id. An id
   that does not match the id pattern is refused and nothing is sent. No
   justification, reason, user or login name, target name, session data, grants or
   error text. CRLF text, bare CR or LF in any interpolated value is rejected,
   standard dot-stuffing prevents SMTP smuggling, total size at most 4 KiB, no
   HTML, attachments or remote content.
7. Abuse limits: per-destination token bucket (suggested 30 messages per minute,
   burst 10), per-send timeout (suggested 15 s), one connection per batch, bounded
   server reply reads (line length and count).
8. Failure: fixed-reason errors (`email: send failed`, `email: tls required`, ...)
   with no address, host, server reply or credential text. A non-2xx/3xx reply is
   a failure. A destination that cannot be built at startup leaves the
   access-request API unregistered (fail closed) and writes a fixed-reason system
   event; the controller keeps running (security decision on #496).
9. Audit: a fixed-reason system event on startup failure and on repeated delivery
   failure; never recipient addresses, host, credentials or reply text. A recipient
   count may be logged.
10. Tests (pure Go, fake SMTP server in `*_test.go`): plaintext refused; STARTTLS
    not offered aborts before AUTH; invalid or mismatched certificate fails;
    guarded destinations refused; CRLF/NUL/space/display name in `from` or `to`
    rejected at config time; non-id characters in the id refused with nothing sent;
    golden message test (no request-derived text); dot-stuffing and bare CR/LF
    smuggling; password never in errors, `fmt` output (all verbs) or logs; rate
    limit; oversized server reply.

Use the Go standard library (`net/smtp` driven over a connection we establish) or
a vetted, pinned module reviewed in its own PR. No hand-rolled crypto or auth.

## Out of scope or rejected

- Request-supplied justification in the body (option 2): rejected; revisiting it
  needs a new security decision.
- Plaintext SMTP, opportunistic STARTTLS, `skip_verify` or any insecure flag.
- API, CLI or database configuration of email destinations.
- Request-supplied recipients or request-supplied link hosts.
- DKIM, S/MIME or end-to-end message authentication.

## Threat model

Resisted: header and command injection (fixed templates, validated config, no bare
CR/LF), SMTP smuggling, STARTTLS stripping and unverified certificates, SSRF
through the host setting, leakage of user text, mail bombing (caps and rate limit),
link phishing (links only from the configured controller address).

Not resisted: a compromised SMTP relay or mailbox can read ids and links and learn
that a request exists; delivery is not guaranteed. Links still need a normal
controller login and the approval grant, so a mail alone cannot approve anything.

## Slicing (to be filed by the technical PM)

1. Config validation for `email` destinations, type still rejected.
2. Guarded TLS-only SMTP client with the fake-server tests above.
3. Fixed templates and golden tests.
4. Rate limit and failure events.
5. Enabling slice (accept `type = "email"`), last, only after 1-4 and docs exist.

## Open questions for the security reviewer

Decided on #496: a global cap across destinations is required (60 per minute,
burst 20, shared by all email destinations); `controller_address` is a new
required, operator-set, https-only key; an unbuildable destination keeps the
API unregistered without stopping the controller; no SMTP password minimum.
