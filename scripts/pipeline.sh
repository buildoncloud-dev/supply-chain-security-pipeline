#!/usr/bin/env bash
# Local replica of .github/workflows/secure-supply-chain.yaml.
#
# Same stages, same order, same gates -- so the demo can prove the CI behaviour
# without needing a GitHub runner and an OIDC issuer. The one deliberate
# difference is the trust anchor: this script signs with a local keypair
# (--key) where CI signs keyless. See docs/keyless-signing.md.
#
#   scripts/pipeline.sh all
#   scripts/pipeline.sh build scan sbom push sign verify
#   DOCKERFILE=demo/vulnerable/Dockerfile CONTEXT=demo/vulnerable TAG=9.9.9-cve \
#     scripts/pipeline.sh build scan
#
# Signing needs a passphrase for the demo keypair. It is never stored in this
# repository: supply it in the environment variable cosign reads for key
# decryption (see docs/keyless-signing.md, "Running the demo locally").
set -euo pipefail

cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$PATH"

# --- configuration ----------------------------------------------------------
# Registry reference as seen from the demo host (NodePort of the in-cluster
# registry). The registry stores repositories by path, not by host, so a push
# here and a pull via the in-cluster DNS name land in the same repository --
# which is what makes the signature discoverable by Kyverno.
REGISTRY="${REGISTRY:-localhost:30500}"
REPO="${REPO:-payments-api}"
TAG="${TAG:-1.0.0}"
DOCKERFILE="${DOCKERFILE:-app/Dockerfile}"
CONTEXT="${CONTEXT:-app}"
KEY_PREFIX="${KEY_PREFIX:-keys/cosign}"
OUT="${OUT:-evidence}"
BUILD_PLATFORM="${BUILD_PLATFORM:-linux/amd64}"

mkdir -p "$OUT" "$(dirname "$KEY_PREFIX")"

image_ref() { echo "${REGISTRY}/${REPO}:${TAG}"; }
digest_ref() { echo "${REGISTRY}/${REPO}@$(cat "${OUT}/digest")"; }

log() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
run() { printf '\033[2m$ %s\033[0m\n' "$*"; "$@"; }

# --- stages -----------------------------------------------------------------
stage_secrets() {
  log "stage: secret scan (gitleaks)"
  if git rev-parse --git-dir >/dev/null 2>&1; then
    run gitleaks detect --source . --config ci/gitleaks.toml --redact --exit-code 1 \
      --report-format sarif --report-path "${OUT}/gitleaks.sarif" --no-banner
  else
    echo "not a git repository: scanning the working tree only"
  fi
  run gitleaks dir . --config ci/gitleaks.toml --redact --exit-code 1 --no-banner
}

stage_iac() {
  log "stage: iac scan (checkov)"
  # Two invocations on purpose: checkov silently ignores --file when --directory
  # is also supplied, so the one-liner this replaces scanned the manifests and
  # never touched the Dockerfile.
  run checkov \
    --directory policy \
    --directory platform \
    --directory .github/workflows \
    --framework kubernetes,github_actions \
    --config-file ci/checkov.yaml \
    --output cli
  run checkov \
    --file "$DOCKERFILE" \
    --framework dockerfile \
    --config-file ci/checkov.yaml \
    --output cli
}

stage_build() {
  log "stage: build ${REGISTRY}/${REPO}:${TAG}"
  docker buildx build \
    --file "$DOCKERFILE" \
    --tag "$(image_ref)" \
    --platform "$BUILD_PLATFORM" \
    --build-arg "VERSION=${TAG}" \
    --build-arg "COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo local)" \
    --build-arg "BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --provenance=false \
    --sbom=false \
    --load \
    "$CONTEXT"
  # buildx reports no manifest digest for a --load build, because no registry
  # manifest exists yet. Record the local image id so the evidence trail shows
  # what was built and scanned; stage_push establishes the registry-side digest.
  docker image inspect --format '{{.Id}}' "$(image_ref)" > "${OUT}/local-image-id"
  echo "local image id: $(cat "${OUT}/local-image-id")"
}

stage_scan() {
  log "stage: vulnerability gate (trivy, fail on CRITICAL)"
  # --exit-code 1 turns any CRITICAL finding into a failed stage, which stops the
  # pipeline before the image is ever pushed. HIGH is visible but not fatal.
  local rc=0
  run trivy image \
    --scanners vuln \
    --severity CRITICAL \
    --exit-code 1 \
    --ignore-unfixed=false \
    --quiet \
    --format table \
    --output "${OUT}/trivy-image.txt" \
    "$(image_ref)" || rc=$?

  # Always print the report. On failure it is the evidence of what blocked the
  # build; on success it is the proof that the image really was scanned.
  cat "${OUT}/trivy-image.txt"
  if [ "$rc" -ne 0 ]; then
    echo
    echo "trivy exited ${rc}: CRITICAL findings block the build before the push" >&2
    exit "$rc"
  fi

  run trivy image \
    --scanners vuln \
    --severity CRITICAL,HIGH \
    --format cyclonedx \
    --output "${OUT}/trivy-image.cdx.json" \
    "$(image_ref)"
  run trivy config --exit-code 1 --severity CRITICAL,HIGH --quiet "$DOCKERFILE"
}

stage_sbom() {
  log "stage: sbom (syft, SPDX + CycloneDX)"
  run syft scan "docker:$(image_ref)" \
    -o "spdx-json=${OUT}/sbom.spdx.json" \
    -o "cyclonedx-json=${OUT}/sbom.cdx.json"
  echo "spdx packages: $(jq '.packages | length' "${OUT}/sbom.spdx.json")"
}

stage_push() {
  log "stage: push"
  run docker push "$(image_ref)"

  local pushed_digest current_digest
  pushed_digest="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$(image_ref)" \
    | grep "^${REGISTRY}/${REPO}@" | head -1 | cut -d@ -f2)"
  if [ -z "$pushed_digest" ]; then
    echo "could not read the manifest digest our push produced" >&2
    exit 1
  fi

  # Ask the registry what the tag resolves to right now. If that is not the
  # digest our push produced, the tag moved between the scan and the signature
  # and we would be attesting an image nobody scanned. Fail closed.
  current_digest="$(curl -fsSI \
      -H 'Accept: application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json' \
      "http://${REGISTRY}/v2/${REPO}/manifests/${TAG}" \
    | tr -d '\r' | awk -F': ' 'tolower($1) == "docker-content-digest" { print $2 }')"
  if [ -z "$current_digest" ]; then
    echo "registry did not return a digest for ${REPO}:${TAG}" >&2
    exit 1
  fi
  if [ "$current_digest" != "$pushed_digest" ]; then
    echo "tag moved: our push produced ${pushed_digest}, registry now serves ${current_digest}" >&2
    echo "refusing to sign a digest that no longer matches the scanned push" >&2
    exit 1
  fi

  echo "$current_digest" > "${OUT}/digest"
  echo "manifest digest: ${current_digest}"
  echo "registry still serves the digest our push produced"
}

stage_sign() {
  log "stage: sign + attest (local key)"
  # stdin is closed on the cosign calls below: if the passphrase is missing,
  # cosign fails instead of blocking on an interactive prompt.
  if [ ! -f "${KEY_PREFIX}.key" ]; then
    echo "generating a throwaway keypair at ${KEY_PREFIX}.key"
    cosign generate-key-pair --output-key-prefix "$KEY_PREFIX" < /dev/null
  fi
  local ref
  ref="$(digest_ref)"
  # --tlog-upload=false keeps the demo offline; the local-key policy is
  # configured with ignoreTlog: true to match. Keyless CI does the opposite.
  run cosign sign --yes --key "${KEY_PREFIX}.key" --tlog-upload=false \
    --allow-insecure-registry "$ref" < /dev/null
  run cosign attest --yes --key "${KEY_PREFIX}.key" --type spdxjson \
    --predicate "${OUT}/sbom.spdx.json" --tlog-upload=false \
    --allow-insecure-registry "$ref" < /dev/null
  run python3 ci/provenance/generate.py \
    --image "${REGISTRY}/${REPO}" \
    --digest "$(cat "${OUT}/digest")" \
    --tag "$TAG" \
    --output "${OUT}/provenance.json" \
    --sbom "${OUT}/sbom.spdx.json"
  run cosign attest --yes --key "${KEY_PREFIX}.key" --type slsaprovenance1 \
    --predicate "${OUT}/provenance.json" --tlog-upload=false \
    --allow-insecure-registry "$ref" < /dev/null
}

stage_verify() {
  log "stage: self-verify"
  local ref
  ref="$(digest_ref)"
  run cosign verify --key "${KEY_PREFIX}.pub" --insecure-ignore-tlog \
    --allow-insecure-registry "$ref"
  run cosign verify-attestation --key "${KEY_PREFIX}.pub" --type spdxjson \
    --insecure-ignore-tlog --allow-insecure-registry "$ref"
  run cosign verify-attestation --key "${KEY_PREFIX}.pub" --type slsaprovenance1 \
    --insecure-ignore-tlog --allow-insecure-registry "$ref"
}

# --- dispatch ---------------------------------------------------------------
if [ $# -eq 0 ]; then
  set -- all
fi

for stage in "$@"; do
  case "$stage" in
    all) stage_secrets; stage_iac; stage_build; stage_scan; stage_sbom; stage_push; stage_sign; stage_verify ;;
    secrets) stage_secrets ;;
    iac) stage_iac ;;
    build) stage_build ;;
    scan) stage_scan ;;
    sbom) stage_sbom ;;
    push) stage_push ;;
    sign) stage_sign ;;
    verify) stage_verify ;;
    *) echo "unknown stage: $stage" >&2; exit 2 ;;
  esac
done
