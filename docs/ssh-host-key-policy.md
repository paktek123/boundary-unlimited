# SSH target host key policy (storage and validation)

Tracking: epic #1 (SSH credential injection), issues #362 (storage) and #364
(API). Security decision: no trust on first use; the policy is explicit on the
target and is mandatory for an SSH target once credential injection or session
recording is enabled.

> **Status: storage and validation are merged; no API accepts the policy yet.**
> Targets cannot be given a host key policy through the controller API or the
> CLI until #364 lands. Until then the stored value is empty, and the worker
> refuses SSH sessions that have no policy.

## What is stored

A target carries two lists, both in `authorized_keys` format, one entry per
line:

| Field | Meaning |
|---|---|
| `host_key_policy_keys` | Pinned upstream host public keys, trusted exactly. |
| `host_key_policy_cas` | Public keys of certificate authorities trusted to sign upstream host certificates. |

Both are stored in the `target_ssh` table (migration 121 turns the earlier
columns into one bounded, newline-joined text value per list and recreates
`target_all_subtypes` so every target lookup reads the policy back).

## Rules

These rules are enforced on write (`SetHostKeyPolicy`) and again on every read
(`HostKeyPolicy`), so a stored value that breaks a rule is an error and never
an empty or partial policy (`internal/target/ssh/host_key_policy.go`,
`internal/target/ssh/hostkeypolicy/hostkeypolicy.go`):

* At most 16 pinned host keys (`MaxHostKeys`).
* Each entry is at most 4 KiB (`MaxEntryLength`) and must parse as a public key.
* RSA keys must have a modulus of at least 3072 bits (`MinRSABits`).
* No duplicate keys (compared by SHA-256 fingerprint).
* Each host CA entry must parse as a public key.
* Both lists are replaced together, never merged. Surrounding whitespace in
  each entry is trimmed.
* Errors never echo key text. They may name a count or a SHA-256 fingerprint.

A policy with no keys and no CAs is "no policy". A consumer that needs a
policy must refuse that case.

## Enforcement

The worker side is the enforcement point. The SSH handler in
`internal/daemon/worker/proxy/ssh` rejects a session with an empty host key
policy (`ReasonEmptyHostKeyPolicy`) and an invalid one
(`ReasonInvalidHostKeyPolicy`), and verifies the upstream host key against the
pinned keys or a trusted CA. Because the storage layer only holds the value and
nothing in the API sets it yet, no session can use a policy today.

## Authorization gate (controller)

`AuthorizeSession` refuses an `ssh` target before any session exists when
credential injection or session recording is on for it and the target has no
valid host key policy (`internal/daemon/controller/handlers/targets/ssh_host_key_gate.go`,
`requireSshHostKeyPolicy`, Refs #347). The policy is read only from the target
that was looked up, never from the request. A credential source with any
purpose other than `brokered`, and a purpose the gate does not know, counts as
injection (fail closed). Targets of other types, and `ssh` targets with neither
feature, are unaffected. The refusal is a fixed `InvalidParameter` text and
carries no key material.

This gate is only a refusal. The controller does not yet fill the worker's
`SshSessionInput` from the policy, so the worker still refuses every injected or
recorded session today.

## Merged pieces that nothing calls yet

These are libraries; none of them is wired into a running controller, so none
changes behaviour today:

* `host_key_policy_keys` and `host_key_policy_cas` exist on the API
  `SshTargetAttributes` message, and the SSH target handler refuses both with
  "Host key policy is not yet supported." on create and update
  (`internal/daemon/controller/handlers/targets/ssh/ssh.go`).
* `hostkeypolicy.RequireForFeatures` (policy mandatory with injection or
  recording) and `hostkeypolicy.EmitChange` (audit event holding fingerprints
  only) in `internal/target/ssh/hostkeypolicy`.
* `SshPolicyFromTarget` (`handlers/targets/ssh_policy_from_target.go`) and
  `NewSshProtocolContext` (`internal/daemon/cluster/handlers/ssh_protocol_context.go`),
  which build the worker's `SshSessionInput` from a looked-up target. The
  protocol context hook is not installed yet.

## Not yet available

* The API attribute, create and update validation, and the audit event for
  policy changes (#364).
* The controller populating the worker session input from the target's policy
  (the remainder of #347; only the refusal gate above is merged).
* The CLI flags (a follow-up of #364).
