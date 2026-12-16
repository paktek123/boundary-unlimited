# Kubernetes target (status and operator notes)

Tracking: epic #22, issue #27. Design: [docs/rfc/kubernetes-target.md](rfc/kubernetes-target.md).

> **Status: creatable, no sessions yet.** The controller handler for `kubernetes`
> targets (`internal/daemon/controller/handlers/targets/kubernetes`) is linked
> into the binary, so targets can be created and updated through the API, SDK
> (`api/targets`) and `boundary targets create kubernetes`. The worker relay has
> its session input decoder installed, but the controller does not send a
> `KubernetesSessionInput` yet (issue #397), so every kubernetes session is
> refused before any byte is relayed. There are no recording or credential
> injection options; credential sources are limited to the `brokered` purpose.

## What is merged (not enabled)

| Area | Location |
|---|---|
| Target subtype package (store, repository tests) | `internal/target/kubernetes` |
| Inert `target_kubernetes` table (migration 113) | `internal/db/schema/migrations/oss/postgres` |
| `KubernetesTargetAttributes` API proto message (`default_port`, `default_client_port` only: no recording or credential-injection options) and its regenerated SDK pb, used by the target handler | `internal/proto/controller/api/resources/targets`, `sdk/pbs` |
| Worker relay to a Kubernetes API server over mandatory, verified TLS; registered as a proxy handler that refuses every session (fail closed) until a session input decoder is installed | `internal/daemon/worker/proxy/kube` |
| Target handler for `kubernetes` targets (create/update with fail-closed port validation, `brokered`-only credential sources); linked into the controller binary by the #336 registration change; targets are creatable and updatable (no sessions) | `internal/daemon/controller/handlers/targets/kubernetes` |
| Storage for the API server trust material: nullable `ca_certificate` (PEM of public CA certificates, at most 64 KiB) and `tls_server_name` (at most 253 characters, no whitespace) columns on `target_kubernetes` (migration 122), and the validators that accept only CERTIFICATE PEM blocks and a plain DNS name (`validateCACertificate`, `validateTLSServerName`). The target domain type exposes the stored values only through `Target.TLSTrust`, which re-validates on every read; no API attribute accepts them yet (issue #406) and no controller code reads them yet (issue #397), so nothing is enforced from them today | `internal/db/schema/migrations/oss/postgres/122`, `internal/target/kubernetes/tls_material.go` |
| `KubernetesSessionInput` message (non-secret fields only) and its fail-closed worker decoder, installed as the proxy's input decoder. Nothing on the controller side builds the message yet | `internal/proto/controller/servers/services/v1/kubernetes_session_input.proto`, `internal/daemon/worker/proxy/kube/session_input.go` |
| Kubeconfig builder: TLS-verifying, written to a private 0600 temp file, exec-plugin kubeconfigs rejected | `internal/cmd/commands/connect` (`kubeconfig.go`) |
| Parsing of a brokered Kubernetes credential for `hadd connect kube` | `internal/cmd/commands/connect/kubecreds` |

## Properties the feature keeps

* **Verified TLS only.** The worker relay and the generated kubeconfig always
  verify the API server certificate; there is no `insecure-skip-tls-verify`
  option.
* **No exec plugins.** A kubeconfig that runs an external command is rejected,
  so a credential cannot make the client run programs.
* **Private local files.** Generated kubeconfigs are created with mode 0600 and
  removed when the connection ends.
* **Credentials are brokered**, not stored in the kubeconfig by the target.

## Not yet available

* **API attributes for the trust material.** `ca_certificate` and
  `tls_server_name` are stored on the target but cannot be set through the API
  yet (issue #406).
* **Controller session input.** Nothing builds the `KubernetesSessionInput`
  during session authorization, so no kubernetes session can be relayed yet
  (issue #397). Until then the registered worker handler
  (`internal/daemon/worker/proxy/kube/register.go`) refuses every session before
  relaying any byte.
* **End-to-end `boundary connect kube` sessions.** The `kube` subcommand and
  its kubeconfig builder exist (`internal/cmd/commands/connect`), but no session
  can be authorized for a kubernetes target until the items above land
  (issue #26).
The SDK options and `hadd targets create kubernetes` (issue #25, PRs #328
and #329), the session input decoder that lets the registered worker proxy relay a session,
and the `hadd connect kube` flags (issue #26). Until the decoder exists
the registered handler (`internal/daemon/worker/proxy/kube/register.go`)
refuses every session before relaying any byte.
* **Controller session input.** Nothing builds the `KubernetesSessionInput`
  during session authorization, so no kubernetes session can be relayed yet
  (issue #397). Until then the registered worker handler
  (`internal/daemon/worker/proxy/kube/register.go`) refuses every session with
  "missing kubernetes session input" before relaying any byte.
* **`hadd connect kube` flags** and the end-to-end session path (issue #26).
