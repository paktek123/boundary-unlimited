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

## Not yet available

* The API attribute, create and update validation, and the audit event for
  policy changes (#364).
* The controller populating the worker session input from the target's policy
  (#347).
* The CLI flags (a follow-up of #364).
