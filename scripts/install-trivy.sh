#!/bin/sh
# Install a pinned Trivy release after verifying its published SHA-256.
# CI uses the published binary. The worker rebuilds the release with patched Go dependencies.
set -eu

TRIVY_VERSION="0.77.0"
DEST="${1:-/usr/local/bin}"

case "$(uname -m)" in
  x86_64 | amd64) asset="Linux-64bit" sha256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6" ;;
  aarch64 | arm64) asset="Linux-ARM64" sha256="fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595" ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl -fsSL --retry 3 -o "$tmp/trivy.tar.gz" \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${asset}.tar.gz"
echo "${sha256}  $tmp/trivy.tar.gz" | sha256sum -c -
tar -xzf "$tmp/trivy.tar.gz" -C "$tmp" trivy
install -m 0755 "$tmp/trivy" "$DEST/trivy"
