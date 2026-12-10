# Just-in-time access requests (status and operator notes)

Tracking: epic #3, issue #18. Design: [docs/rfc/access-requests.md](rfc/access-requests.md).

> **Status: opt-in.** The access-request API is registered by the controller
> only when the `access_requests` stanza is present, `enabled = true` and the
> policy and notifier (if configured) build; otherwise it stays unregistered
> (fail closed). Every RPC requires an explicit `access_requests:*` grant.
> Revoke is not supported. This page records what exists and the rules the
> feature keeps.

## What is merged

| Area | Location |
|---|---|
| Request lifecycle and state machine (pending, approved, denied, cancelled, expired, revoked) | `internal/accessrequest` (`request.go`) |
| Approval policy (max TTL, self-approval refused) | `internal/accessrequest` (`approval.go`) |
| In-memory and database-backed repositories over the oplog (migrations 114 and 116); concurrent decisions end in exactly one terminal state | `internal/accessrequest` (`memrepo.go`, `dbrepo.go`) |
| Service composing policy, audit events and notifications | `internal/accessrequest` (`service.go`) |
| Grant overlay: approved, unexpired requests add exactly their approved grants for `authorize-session` | `internal/accessrequest/merge.go`, `internal/daemon/controller/handlers/targets/overlay_authorizer.go` |
| Sweeper that audits and then expires overdue requests | `internal/accessrequest` (`sweeper.go`) |
| gRPC adapter for the generated `AccessRequestServiceServer` (requester from the authenticated actor, visibility limited to requester or scope approver, version required for decisions, revoke refused); **not registered** in the controller | `internal/daemon/controller/handlers/accessrequests` |
| `access-request` resource type and its explicit-only grants (`type=access-request;actions=create,list,read,cancel,approve,deny,revoke`); neither `type=*` nor `actions=*` ever covers it | `internal/types/resource`, `internal/perms` |
| Go SDK client for the access-request API (create, read, list, approve, deny, cancel, revoke); the controller does not serve the API yet, so every call fails | `api/accessrequests` |
| Notification fan-out and `notifier` config (the stanza is still refused at load) | `internal/notify`, [docs/notifier.md](notifier.md) |
| gRPC adapter for the generated `AccessRequestServiceServer` (requester from the authenticated actor, visibility limited to requester or scope approver, version required for decisions, revoke refused); registered by `buildAccessRequestServer` (`internal/daemon/controller/accessrequest_server.go`) only when the stanza is enabled and valid | `internal/daemon/controller/handlers/accessrequests` |
| `access-request` resource type and its explicit-only grants (`type=access-request;actions=create,list,read,cancel,approve,deny,revoke`); neither `type=*` nor `actions=*` ever covers it | `internal/types/resource`, `internal/perms` |
| Go SDK client for the access-request API (create, read, list, approve, deny, cancel, revoke); the controller serves the API only when `access_requests` is enabled | `api/accessrequests` |
| Notification fan-out and `notifier` config (the `notifier` stanza is accepted; see below) | `internal/notify`, [docs/notifier.md](notifier.md) |

## Rules the feature keeps

* **Fail closed.** If the overlay source, clock or audit sink fails, the user
  keeps only their normal grants; an unauditable grant is never given.
* **Narrow grants.** Overlay grants are limited to the request's scope and
  wildcard grants are dropped. Approval is bound to the exact grants that were
  reviewed (grant hash).
* **Approvers cannot give more than they have.** Besides the explicit
  `approve` grant, the approver needs every requested grant: the same string, or
  broader permissions that allow each requested action on each requested id in
  the request's scope. A request that names all ids or all actions, no id, a
  child type under a parent id, output fields or a template is only accepted as
  an exact string. The approver's own temporary access does not count.
* **No self-approval**, and terminal requests are frozen.
* **Audited.** Create, approve, deny, cancel, expire and every overlay grant
  emit identifier-only events; justifications and secrets are never included.
* Access ends at the approved `not_after` time even if nobody revokes it.

## CLI and Go SDK

The `boundary-unlimited access-requests` commands (`create`, `read`, `list`, `approve`,
`deny`, `cancel`, `revoke`) and the Go SDK package `api/accessrequests` talk to
the access-request API. Against a controller where `access_requests` is absent
or disabled the API is not registered and the commands report a server error.
The CLI makes no authorization decision: the controller enforces explicit
`access-request` grants on every RPC, refuses self-approval and hides other
users' requests. `revoke` is refused by the server (not supported).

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
would silently do nothing. Setting `enabled = true` registers the API (see the
status above).

## Not yet available

The adapter relies on an `ActorResolver`. `VerifiedActorResolver`
(`internal/daemon/controller/handlers/accessrequests/verified_actor.go`, issue
#338) implements it over `auth.Verify`: the actor id comes from the verified
result, anonymous and recovery-token callers are refused with one fixed error,
and `CanApprove` is true only when the verified ACL holds an explicit `approve`
grant of the form `ids=*;type=access-request;actions=approve` on the request's
stored scope (wildcard type or action grants never qualify). It is the
resolver the registered service uses.

Not available: revoke and any UI. The grant overlay is merged as a library; this
page does not claim it is applied at `authorize-session` in the running
controller.
