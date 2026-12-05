# Just-in-time access requests (status and operator notes)

Tracking: epic #3, issue #18. Design: [docs/rfc/access-requests.md](rfc/access-requests.md).

> **Status: not usable yet.** There is no API, CLI or SDK to create, approve or
> list access requests (issue #18), and requests cannot be created through any
> endpoint. The state machine, approval policy, repository, service, grant
> overlay and sweeper are merged as libraries. This page records what exists
> and the rules the feature keeps; it will be updated when the API lands.

## What is merged

| Area | Location |
|---|---|
| Request lifecycle and state machine (pending, approved, denied, cancelled, expired, revoked) | `internal/accessrequest` (`request.go`) |
| Approval policy (max TTL, self-approval refused) | `internal/accessrequest` (`approval.go`) |
| In-memory and database-backed repositories over the oplog (migrations 114 and 116); concurrent decisions end in exactly one terminal state | `internal/accessrequest` (`memrepo.go`, `dbrepo.go`) |
| Service composing policy, audit events and notifications | `internal/accessrequest` (`service.go`) |
| Grant overlay: approved, unexpired requests add exactly their approved grants for `authorize-session` | `internal/accessrequest/merge.go`, `internal/daemon/controller/handlers/targets/overlay_authorizer.go` |
| Sweeper that audits and then expires overdue requests | `internal/accessrequest` (`sweeper.go`) |
| gRPC adapter for the generated `AccessRequestServiceServer` (requester from the authenticated actor, visibility limited to requester or scope approver, version required for decisions, revoke refused). The controller registers it only when the `access_requests` stanza is enabled and valid (fail closed) | `internal/daemon/controller/handlers/accessrequests`, `internal/daemon/controller/accessrequest_server.go` |
| `access-request` resource type and its explicit-only grants (`type=access-request;actions=create,list,read,cancel,approve,deny,revoke`); neither `type=*` nor `actions=*` ever covers it | `internal/types/resource`, `internal/perms` |
| Go SDK client for the access-request API (create, read, list, approve, deny, cancel, revoke); the controller serves the API only when `access_requests` is enabled (see the stanza section) | `api/accessrequests` |
| Notification fan-out and `notifier` config (the stanza is still refused at load) | `internal/notify`, [docs/notifier.md](notifier.md) |

## Rules the feature keeps

* **Fail closed.** If the overlay source, clock or audit sink fails, the user
  keeps only their normal grants; an unauditable grant is never given.
* **Narrow grants.** Overlay grants are limited to the request's scope and
  wildcard grants are dropped. Approval is bound to the exact grants that were
  reviewed (grant hash).
* **No self-approval**, and terminal requests are frozen.
* **Audited.** Create, approve, deny, cancel, expire and every overlay grant
  emit identifier-only events; justifications and secrets are never included.
* Access ends at the approved `not_after` time even if nobody revokes it.

## CLI and Go SDK (not usable yet)

The `boundary access-requests` commands (`create`, `read`, `list`, `approve`,
`deny`, `cancel`, `revoke`) and the Go SDK package `api/accessrequests` exist.
The controller registers the access-request API only when `access_requests` is
enabled with a valid `max_ttl` (see below). With the stanza absent, the
commands fail with a server error that wraps "not found". The CLI makes no
authorization decision: the controller enforces explicit `access-request`
grants, refuses self-approval and hides other users' requests.

* `create` takes `-scope-id`, `-grant` (repeatable), `-duration-seconds` (an
  integer or a duration such as `1h`) and `-justification`. It has no name or
  description. Its generated `-h` usage example still mentions name and
  description; ignore it.
* `approve`, `deny`, `cancel` and `revoke` take `-id` and an optional
  `-version`; without it the command reads the request first (check-and-set).
  `revoke` may be refused by the server until it is supported.

## Configuration stanza (`access_requests`)

The optional `access_requests` block is parsed at startup
(`internal/cmd/config/access_requests.go`). It is disabled by default.

```hcl
access_requests {
  enabled = true
  max_ttl = "1h"
}
```

| Key | Meaning |
|---|---|
| `enabled` | `false` by default. When `false` nothing is built and the API stays unregistered. |
| `max_ttl` | Caps the approved duration. Required, and must be greater than zero, when `enabled` is `true`. |

`default_ttl` and `require_justification` are rejected with a
"not yet supported" error. No approval code enforces them yet, so accepting them
would silently do nothing.

With `enabled = true` and a valid `max_ttl`, the controller builds the
access-request service over the database and registers the gRPC service and its
HTTP gateway at startup (`internal/daemon/controller/accessrequest_server.go`).
If the policy or any dependency cannot be built, the API stays unregistered and
a system event gives a fixed reason. Each RPC still needs an explicit
`access_requests:*` grant. No notifier is wired yet (#346), so no notification
is sent; requests and approvals work without one (Refs #322).

## Not yet available

The adapter relies on an `ActorResolver`. `VerifiedActorResolver`
(`internal/daemon/controller/handlers/accessrequests/verified_actor.go`, issue
#338) implements it over `auth.Verify`: the actor id comes from the verified
result, anonymous and recovery-token callers are refused with one fixed error,
and `CanApprove` is true only when the verified ACL holds an explicit `approve`
grant of the form `ids=*;type=access-request;actions=approve` on the request's
stored scope (wildcard type or action grants never qualify). The controller
uses it when it registers the API (see the stanza above). Still missing: the
notifier wiring (#346), the grant overlay on the same service instance (#262),
revoke, and any UI.
