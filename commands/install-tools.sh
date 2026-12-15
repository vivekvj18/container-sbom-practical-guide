#!/usr/bin/env bash
set -euo pipefail
target="${1:-$PWD/tools}"
mkdir "$target"
target="$(cd "$target" && pwd)"
platform="$(uname -s)/$(uname -m)"
[[ "$platform" == Linux/x86_64 ]] || { echo "This recipe requires Linux/amd64." >&2; exit 1; }
fetch() {
  local url="$1" digest="$2" file="$3" limit="$4"
  curl -fLsS --max-filesize "$limit" --max-time 180 "$url" -o "$file"
  printf '%s  %s\n' "$digest" "$file" | sha256sum -c -
}
fetch https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b "$target/syft.tar.gz" 33000000
tar -xzf "$target/syft.tar.gz" -C "$target" syft
fetch https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 "$target/trivy.tar.gz" 55000000
tar -xzf "$target/trivy.tar.gz" -C "$target" trivy
fetch https://github.com/cdxgen/cdxgen/releases/download/v13.9.0/cdxgen-linux-amd64 5e4960e692569f487331709aa112c9ef04428be97de267188e0f5fcf5fe5d47c "$target/cdxgen" 200000000
chmod u+x "$target/cdxgen"
SYFT_CHECK_FOR_APP_UPDATE=false "$target/syft" version | tee "$target/syft.version"
"$target/trivy" --version | tee "$target/trivy.version"
"$target/cdxgen" --version | tee "$target/cdxgen.version"
grep -Eq '^Version:[[:space:]]+1[.]57[.]2[[:space:]]*$' "$target/syft.version"
grep -Eq '^Version:[[:space:]]+0[.]77[.]0[[:space:]]*$' "$target/trivy.version"
sed -E $'s/\x1b\\[[0-9;]*m//g' "$target/cdxgen.version" | grep -Eq '^CycloneDX Generator 13[.]9[.]0[[:space:]]*$'
(cd "$target" && sha256sum -c - <<'CHECKSUMS'
17cc40c1e40dbfdeb8c84b6d9928909bceb793f22e8a8023ef408625f1d96ec5  syft
ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37  trivy
5e4960e692569f487331709aa112c9ef04428be97de267188e0f5fcf5fe5d47c  cdxgen
CHECKSUMS
)
(cd "$target" && sha256sum syft trivy cdxgen syft.tar.gz trivy.tar.gz > TOOL_SHA256SUMS)
