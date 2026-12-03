#!/usr/bin/env bash
# Installs the supply-chain toolchain into ~/.local/bin without needing root.
# Idempotent: binaries already at the pinned version are left alone.
set -euo pipefail

COSIGN_VERSION="${COSIGN_VERSION:-v2.6.5}"
SYFT_VERSION="${SYFT_VERSION:-v1.55.0}"
TRIVY_VERSION="${TRIVY_VERSION:-v0.76.1}"
GITLEAKS_VERSION="${GITLEAKS_VERSION:-v8.30.1}"
CHECKOV_VERSION="${CHECKOV_VERSION:-3.2.329}"

BIN="${BIN:-$HOME/.local/bin}"
mkdir -p "$BIN"

case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64; GITLEAKS_ARCH=x64 ;;
  aarch64 | arm64) ARCH=arm64; GITLEAKS_ARCH=arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

have() { # have <name> <version-arg>
  command -v "$1" >/dev/null 2>&1 && "$1" version 2>/dev/null | grep -q "$2"
}

fetch() { # fetch <url> <dest>
  local url="$1" dest="$2"
  echo "  downloading $(basename "$url")"
  curl -fsSL --retry 3 --retry-delay 2 "$url" -o "$dest"
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "== cosign $COSIGN_VERSION =="
if have cosign "$(echo "$COSIGN_VERSION" | tr -d v)"; then
  echo "  already installed"
else
  fetch "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-${ARCH}" "$tmp/cosign"
  install -m 0755 "$tmp/cosign" "$BIN/cosign"
fi

echo "== syft $SYFT_VERSION =="
if have syft "$(echo "$SYFT_VERSION" | tr -d v)"; then
  echo "  already installed"
else
  fetch "https://github.com/anchore/syft/releases/download/${SYFT_VERSION}/syft_${SYFT_VERSION#v}_linux_${ARCH}.tar.gz" "$tmp/syft.tgz"
  tar -xzf "$tmp/syft.tgz" -C "$tmp" syft
  install -m 0755 "$tmp/syft" "$BIN/syft"
fi

echo "== trivy $TRIVY_VERSION =="
if have trivy "$(echo "$TRIVY_VERSION" | tr -d v)"; then
  echo "  already installed"
else
  fetch "https://github.com/aquasecurity/trivy/releases/download/${TRIVY_VERSION}/trivy_${TRIVY_VERSION#v}_Linux-64bit.tar.gz" "$tmp/trivy.tgz"
  tar -xzf "$tmp/trivy.tgz" -C "$tmp" trivy
  install -m 0755 "$tmp/trivy" "$BIN/trivy"
fi

echo "== gitleaks $GITLEAKS_VERSION =="
if have gitleaks "$(echo "$GITLEAKS_VERSION" | tr -d v)"; then
  echo "  already installed"
else
  fetch "https://github.com/gitleaks/gitleaks/releases/download/${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION#v}_linux_${GITLEAKS_ARCH}.tar.gz" "$tmp/gitleaks.tgz"
  tar -xzf "$tmp/gitleaks.tgz" -C "$tmp" gitleaks
  install -m 0755 "$tmp/gitleaks" "$BIN/gitleaks"
fi

echo "== checkov $CHECKOV_VERSION =="
# The version check, not just `command -v`, matters here: WSL exposes Windows
# PATH entries, so a Windows-installed checkov can be found and then fail with
# "bad interpreter" because its shebang is a Windows path.
if command -v checkov >/dev/null 2>&1 && checkov --version 2>/dev/null | grep -qx "$CHECKOV_VERSION"; then
  echo "  already installed"
else
  # User install: no root, and no distro python3-venv package required.
  python3 -m pip install --quiet --user "checkov==${CHECKOV_VERSION}"
  hash -r
fi

echo
echo "Installed into $BIN:"
for b in cosign syft trivy gitleaks; do printf '  %-9s %s\n' "$b" "$("$BIN/$b" version 2>/dev/null | head -1)"; done
printf '  %-9s %s\n' checkov "$(checkov --version 2>/dev/null || echo 'NOT RUNNABLE')"
