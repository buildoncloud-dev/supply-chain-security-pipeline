#!/usr/bin/env bash
# Brings up (or tears down) the demo cluster: kind + in-cluster registry +
# Kyverno + the policy overlay.
#
#   scripts/cluster.sh up      create everything, idempotent
#   scripts/cluster.sh down    delete the cluster
#   scripts/cluster.sh status  what is running
#
# Requires: kind, kubectl, docker (all reachable from the shell running this).
set -euo pipefail

cd "$(dirname "$0")/.."

CLUSTER="${CLUSTER:-supply-chain}"
KYVERNO_VERSION="${KYVERNO_VERSION:-v1.19.2}"
OVERLAY="${OVERLAY:-policy/overlays/local-key}"
REGISTRY_HOST="registry.registry.svc.cluster.local:5000"
REGISTRY_NODEPORT=30500
NODE="${CLUSTER}-control-plane"

log() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

create_cluster() {
  log "kind cluster"
  if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
    echo "cluster '$CLUSTER' already exists"
  else
    kind create cluster --config platform/kind/cluster.yaml --name "$CLUSTER"
  fi
  kubectl config use-context "kind-${CLUSTER}" >/dev/null
  kubectl wait --for=condition=Ready node --all --timeout=180s
}

install_registry() {
  log "in-cluster registry"
  kubectl apply -f platform/registry/registry.yaml
  kubectl -n registry rollout status deployment/registry --timeout=180s
}

# Teach the node's containerd where the registry actually lives. The image
# reference keeps the in-cluster DNS name (so Kyverno and the kubelet agree),
# but the transport goes to the NodePort on the node itself.
configure_containerd() {
  log "containerd registry mirror"
  local dir="/etc/containerd/certs.d/${REGISTRY_HOST}"
  docker exec "$NODE" mkdir -p "$dir"
  docker exec -i "$NODE" tee "${dir}/hosts.toml" >/dev/null <<EOF
server = "http://localhost:${REGISTRY_NODEPORT}"

[host."http://localhost:${REGISTRY_NODEPORT}"]
  capabilities = ["pull", "resolve"]
  skip_verify = true
EOF

  # containerd only reads certs.d when its config points at that directory, and
  # the kind node image does not set it. Without this the resolver falls back to
  # HTTPS against the image's hostname and fails to resolve it from inside the
  # node: "dial tcp: lookup registry.registry.svc.cluster.local: no such host".
  if docker exec "$NODE" grep -q 'certs.d' /etc/containerd/config.toml; then
    echo "containerd already configured to read certs.d"
  else
    printf '\n[plugins."io.containerd.grpc.v1.cri".registry]\n  config_path = "/etc/containerd/certs.d"\n' \
      | docker exec -i "$NODE" tee -a /etc/containerd/config.toml >/dev/null
    echo "enabled certs.d in the node containerd config"
  fi

  docker exec "$NODE" systemctl restart containerd
  kubectl wait --for=condition=Ready node --all --timeout=180s
  echo "node pulls ${REGISTRY_HOST} via http://localhost:${REGISTRY_NODEPORT}"
}

install_kyverno() {
  log "kyverno ${KYVERNO_VERSION}"
  if kubectl get namespace kyverno >/dev/null 2>&1; then
    echo "kyverno namespace already present; reapplying manifests"
  fi
  # Server-side apply is required: the Kyverno CRDs carry schemas larger than the
  # 262144-byte limit kubectl's client-side apply enforces via annotations.
  kubectl apply --server-side --force-conflicts \
    -f "https://github.com/kyverno/kyverno/releases/download/${KYVERNO_VERSION}/install.yaml"
  kubectl -n kyverno rollout status deployment -l app.kubernetes.io/component=admission-controller --timeout=300s
  kubectl -n kyverno rollout status deployment -l app.kubernetes.io/component=background-controller --timeout=300s || true
}

# Kyverno fetches signatures over the registry API. The demo registry is plain
# HTTP, and Kyverno refuses that unless explicitly told otherwise. This is a
# demo-only concession; a real cluster uses TLS and drops this flag.
allow_insecure_registry() {
  log "allow insecure registry (demo only)"
  local deploy idx desired
  deploy="$(kubectl -n kyverno get deploy \
    -l app.kubernetes.io/component=admission-controller \
    -o jsonpath='{.items[0].metadata.name}')"
  if [ -z "$deploy" ]; then
    echo "could not find the admission controller deployment" >&2
    exit 1
  fi
  idx="$(kubectl -n kyverno get deploy "$deploy" -o json \
    | jq -r '[.spec.template.spec.containers[].name] | index("kyverno") // 0')"

  # The stock manifests ship this flag as --allowInsecureRegistry=false, so
  # "the flag is present" is not the same as "the flag is enabled". Rebuild the
  # argument list with exactly one true form; re-running is a no-op.
  desired="$(mktemp)"
  kubectl -n kyverno get deploy "$deploy" -o json \
    | jq --argjson idx "$idx" \
        '[.spec.template.spec.containers[$idx].args[] | select(startswith("--allowInsecureRegistry") | not)]
         + ["--allowInsecureRegistry"]' > "$desired"
  kubectl -n kyverno patch deploy "$deploy" --type=json \
    -p "[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/${idx}/args\",\"value\":$(cat "$desired")}]"
  rm -f "$desired"
  kubectl -n kyverno rollout status "deployment/${deploy}" --timeout=300s
}

install_pubkey() {
  log "signing public key"
  if [ -f keys/cosign.pub ]; then
    kubectl -n kyverno create secret generic cosign-public-key \
      --from-file=cosign.pub=keys/cosign.pub \
      --dry-run=client -o yaml | kubectl apply -f -
    echo "secret kyverno/cosign-public-key updated"
  else
    cat >&2 <<'MSG'
keys/cosign.pub not found.

The verification policy has no key to trust without it, and applying the policy
anyway would reject every image in the namespace. Create the keypair and sign an
image first, then apply the policies:

    scripts/pipeline.sh build scan sbom push sign
    scripts/cluster.sh policies
MSG
    exit 1
  fi
}

apply_policies() {
  log "policies (${OVERLAY})"
  kubectl apply -k "$OVERLAY"
  kubectl wait --for=condition=Ready clusterpolicy --all --timeout=180s
  kubectl get clusterpolicy
}

status() {
  kubectl get nodes -o wide
  echo
  kubectl -n registry get deploy,svc
  echo
  kubectl -n kyverno get deploy
  echo
  kubectl get clusterpolicy
  echo
  kubectl -n payments get pods 2>/dev/null || echo "no payments pods"
}

case "${1:-up}" in
  up)
    create_cluster
    install_registry
    configure_containerd
    install_kyverno
    allow_insecure_registry
    # A first run has no signing key yet: scripts/pipeline.sh creates it, and it
    # needs the registry this step just installed. Defer the policy step rather
    # than apply a verification policy whose Secret does not exist.
    if [ -f keys/cosign.pub ]; then
      install_pubkey
      apply_policies
    else
      log "policies deferred"
      echo "No signing key yet. Run the pipeline, then:"
      echo "    scripts/cluster.sh policies"
    fi
    log "ready"
    ;;
  policies)
    install_pubkey
    apply_policies
    ;;
  down)
    kind delete cluster --name "$CLUSTER"
    ;;
  status) status ;;
  *)
    echo "usage: $0 {up|policies|down|status}" >&2
    exit 2
    ;;
esac
