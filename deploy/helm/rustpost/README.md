# RustPost Helm chart

Runs RustPost on Kubernetes: one server pod with its configuration and
message bodies on persistent volumes, a LoadBalancer Service for the mail
ports and HTTPS, and PostgreSQL in the same release (the official `postgres`
image) or your own. Tested on k3s with its ServiceLB.

The full guide, with k3s, cert-manager and DNS, is at
<https://www.rustpost.org/en/docs/kubernetes/>.

RustPost is an alpha version: do not trust it with real mail yet.

```sh
version=0.1.0-alpha.1
chart=https://github.com/Rust-Post/rustpost-server/releases/download/v$version/rustpost-helm-$version.tgz
helm install rustpost "$chart" \
  --namespace mail --create-namespace \
  --set hostname=mail.example.org \
  --set tls.secretName=mail-tls          # optional: a kubernetes.io/tls Secret
kubectl -n mail logs deploy/rustpost | grep -A1 -E "setup wizard|fingerprint"
kubectl -n mail port-forward svc/rustpost 8443:443
```

Open the link from the log with `https://localhost:8443` as its host and
port, and answer the setup wizard. Or set `setup.mode=cli` and the
`setup.*` values to configure the server without a browser.

What to know:

- **Upgrading.** Back up, then `helm upgrade rustpost <the new release's
  chart> -n mail --reset-then-reuse-values` (Helm 3.14 or later). Not
  `--reuse-values`: it keeps the old chart's defaults, its image version
  included. If you set `image.tag` or `image.digest` yourself, change or
  clear it too, or the server stays on that image.
- **One replica.** Several active nodes are not supported yet. The
  Deployment uses `Recreate`, and the volumes are `ReadWriteOnce`.
- **Client addresses.** `service.externalTrafficPolicy: Local` (the default)
  keeps the client's address, which SPF, blocklists and rate limits need.
  On k3s, ServiceLB passes it through; with `Cluster` every connection would
  come from a node address.
- **Port 443 on k3s.** k3s's bundled Traefik also wants 80 and 443. Install
  k3s with `--disable=traefik`, or give RustPost its own address.
- **Certificates** are read when the server starts: restart the pod after a
  renewal (`kubectl rollout restart deploy/rustpost`), or let a tool such
  as Reloader do it through `podAnnotations`.
- **Uninstalling keeps the mail.** The configuration, data and database
  volumes, and the generated database password, carry
  `helm.sh/resource-policy: keep` or are retained by the StatefulSet.
  Delete them by hand to remove everything.

Every value is described in [values.yaml](values.yaml).
