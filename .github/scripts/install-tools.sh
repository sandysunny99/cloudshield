#!/usr/bin/env bash
# Install pinned scanner and policy binaries into ./.tools/bin, checking each
# download against the checksum file published with the same release.
#
# Versions are pinned on purpose. The Trivy GitHub Actions and one Trivy release
# were compromised in March 2026 (CVE-2026-33634), so this script avoids the
# third-party actions and never installs "latest". Bump versions by hand after
# reading the release notes.
set -euo pipefail

TRIVY_VERSION="${TRIVY_VERSION:-0.73.0}"
SYFT_VERSION="${SYFT_VERSION:-1.57.2}"
GRYPE_VERSION="${GRYPE_VERSION:-0.121.0}"
OPA_VERSION="${OPA_VERSION:-1.23.0}"

BIN="${TOOLS_BIN:-$PWD/.tools/bin}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$BIN"

fetch() { curl -fsSL --retry 3 --retry-delay 2 -o "$2" "$1"; }

# goreleaser-style release: <archive> plus <checksums file> listing "<sha256>  <archive>"
install_archive() {
  local name="$1" url_base="$2" archive="$3" sums="$4"
  fetch "$url_base/$archive" "$WORK/$archive"
  fetch "$url_base/$sums" "$WORK/$sums"
  (cd "$WORK" && grep -E "[[:space:]]\*?${archive}\$" "$sums" | sha256sum -c -)
  tar -xzf "$WORK/$archive" -C "$WORK" "$name"
  install -m 0755 "$WORK/$name" "$BIN/$name"
}

case "${1:-all}" in
  scanners|all)
    install_archive trivy "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}" \
      "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" "trivy_${TRIVY_VERSION}_checksums.txt"
    install_archive syft "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}" \
      "syft_${SYFT_VERSION}_linux_amd64.tar.gz" "syft_${SYFT_VERSION}_checksums.txt"
    install_archive grype "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}" \
      "grype_${GRYPE_VERSION}_linux_amd64.tar.gz" "grype_${GRYPE_VERSION}_checksums.txt"
    ;;&
  opa|all)
    base="https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}"
    fetch "$base/opa_linux_amd64_static" "$WORK/opa"
    fetch "$base/opa_linux_amd64_static.sha256" "$WORK/opa.sha256"
    echo "$(awk '{print $1}' "$WORK/opa.sha256")  $WORK/opa" | sha256sum -c -
    install -m 0755 "$WORK/opa" "$BIN/opa"
    ;;
esac

echo "$BIN" >> "${GITHUB_PATH:-/dev/null}"
ls -l "$BIN"
