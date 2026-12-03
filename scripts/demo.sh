#!/usr/bin/env bash
# Runs the four admission scenarios plus the pipeline CVE gate, capturing the
# exact output of each into evidence/demo/.
#
#   scripts/demo.sh prepare   build + sign 1.0.0, push an unsigned tag, push :latest
#   scripts/demo.sh signed    deploy the signed image (expect: admitted)
#   scripts/demo.sh unsigned  deploy the unsigned image (expect: denied)
#   scripts/demo.sh latest    deploy by mutable tag (expect: denied)
#   scripts/demo.sh root      deploy as UID 0 (expect: denied)
#   scripts/demo.sh cve       run the pipeline on a CRITICAL image (expect: blocked)
#   scripts/demo.sh all
set -uo pipefail

cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$PATH"

REGISTRY="${REGISTRY:-localhost:30500}"
REPO="${REPO:-payments-api}"
OUT="${OUT:-evidence/demo}"
NS=payments

mkdir -p "$OUT"

bold() { printf '\n\033[1m%s\033[0m\n' "$*"; }
rule() { printf '\033[2m%s\033[0m\n' "------------------------------------------------------------"; }

prepare() {
  bold "prepare: signed 1.0.0, plus an unsigned tag and a :latest tag"

  if cosign verify --key keys/cosign.pub --insecure-ignore-tlog \
      --allow-insecure-registry "${REGISTRY}/${REPO}:1.0.0" >/dev/null 2>&1; then
    echo "1.0.0 is already signed; skipping the pipeline run"
  else
    REGISTRY="$REGISTRY" REPO="$REPO" TAG=1.0.0 \
      bash scripts/pipeline.sh build scan sbom push sign verify
  fi

  # An image that never went through signing. This is the "someone pushed
  # straight to the registry" case.
  echo
  echo "building an unsigned tag: ${REPO}:9.9.9-unsigned"
  REGISTRY="$REGISTRY" REPO="$REPO" TAG=9.9.9-unsigned \
    bash scripts/pipeline.sh build push >"${OUT}/00-unsigned-build.txt" 2>&1 \
    || { echo "failed to prepare the unsigned tag"; tail -20 "${OUT}/00-unsigned-build.txt"; }

  # The signed digest under a mutable tag, so the tag rule is the only violation
  # in the :latest scenario.
  docker tag "${REGISTRY}/${REPO}:1.0.0" "${REGISTRY}/${REPO}:latest"
  docker push "${REGISTRY}/${REPO}:latest" >/dev/null 2>&1 && echo "pushed ${REPO}:latest (same digest, signed)"
}

expect_admitted() {
  local file="$1" log="$2"
  bold "scenario: $(basename "$file") -- expect ADMITTED"
  rule
  set +e
  kubectl apply -f "$file" 2>&1 | tee "$log"
  local rc="${PIPESTATUS[0]}"
  set -e
  if [ "$rc" -ne 0 ]; then
    echo "UNEXPECTED: kubectl apply failed"
    return 1
  fi
  kubectl -n "$NS" rollout status deployment -l app.kubernetes.io/name=payments-api --timeout=120s
  echo
  echo "pod is running; what the kubelet will actually pull:"
  kubectl -n "$NS" get pod -l app.kubernetes.io/name=payments-api \
    -o jsonpath='{.items[0].spec.containers[0].image}{"\n"}'
}

expect_denied() {
  local file="$1" log="$2"
  bold "scenario: $(basename "$file") -- expect DENIED"
  rule
  set +e
  kubectl apply -f "$file" 2>&1 | tee "$log"
  local rc="${PIPESTATUS[0]}"
  set -e
  if [ "$rc" -eq 0 ]; then
    echo "UNEXPECTED: the workload was admitted"
    return 1
  fi
  echo "(kubectl exit code: $rc)"
}

scenario_signed() { expect_admitted demo/workloads/signed-allowed.yaml "${OUT}/01-signed-allowed.txt"; }

scenario_unsigned() { expect_denied demo/workloads/unsigned-denied.yaml "${OUT}/02-unsigned-denied.txt"; }

scenario_latest() { expect_denied demo/workloads/latest-denied.yaml "${OUT}/03-latest-denied.txt"; }

scenario_root() { expect_denied demo/workloads/root-denied.yaml "${OUT}/04-root-denied.txt"; }

scenario_cve() {
  bold "scenario: critical CVE image -- expect the pipeline to BLOCK it"
  rule
  set +e
  DOCKERFILE=demo/vulnerable/Dockerfile \
  CONTEXT=demo/vulnerable \
  REGISTRY="$REGISTRY" REPO="$REPO" TAG=9.9.9-cve \
    bash scripts/pipeline.sh build scan >"${OUT}/05-cve-blocked.txt" 2>&1
  local rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    echo "UNEXPECTED: the vulnerable image passed the gate"
    return 1
  fi
  # Show the gate's own output, not a summary of it. The full table is mostly
  # rows with zero findings, so keep the lines that carry the verdict.
  grep -E "stage: vulnerability gate|CRITICAL|Total:|trivy exited" "${OUT}/05-cve-blocked.txt" | head -12
  echo
  echo "pipeline exit code: $rc"
  echo
  echo "confirming the image never reached the registry:"
  if docker manifest inspect "${REGISTRY}/${REPO}:9.9.9-cve" >/dev/null 2>&1; then
    echo "UNEXPECTED: ${REGISTRY}/${REPO}:9.9.9-cve exists in the registry"
    return 1
  else
    echo "  ${REGISTRY}/${REPO}:9.9.9-cve -> not found (never pushed, as intended)"
  fi
}

summary() {
  bold "cluster state"
  rule
  kubectl -n "$NS" get deployments
  echo
  kubectl -n "$NS" get pods -o wide
}

case "${1:-all}" in
  prepare) prepare ;;
  signed) scenario_signed ;;
  unsigned) scenario_unsigned ;;
  latest) scenario_latest ;;
  root) scenario_root ;;
  cve) scenario_cve ;;
  all)
    prepare
    scenario_signed
    scenario_unsigned
    scenario_latest
    scenario_root
    scenario_cve
    summary
    ;;
  *) echo "usage: $0 {prepare|signed|unsigned|latest|root|cve|all}" >&2; exit 2 ;;
esac
