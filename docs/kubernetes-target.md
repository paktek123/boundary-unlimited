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
  yet (issue #406), so no kubernetes target has trust material today.
* **Controller session input.** `BuildSessionInput`
  (`internal/daemon/controller/handlers/targets/kubernetes/session_input.go`)
  builds the `KubernetesSessionInput` from the stored trust only and fails
  closed, but nothing calls it from session authorization yet (issue #397), so
  no kubernetes session can be relayed. Until then the registered worker handler
  (`internal/daemon/worker/proxy/kube/register.go`) refuses every session with
  "missing kubernetes session input" before relaying any byte.
* **End-to-end `hadd connect kube` sessions.** The `kube` subcommand, its flags
  and the kubeconfig builder exist (`internal/cmd/commands/connect`), and the
  command refuses a kubernetes target session that has no usable brokered
  credential. No session can be authorized for a kubernetes target until the
  items above land (issue #26).
