#!/usr/bin/env bash
set -euo pipefail
if (( $# < 2 || $# > 3 )); then
  echo 'Usage: scan-image.sh arangodb|spark NEW_OUTPUT_DIRECTORY [syft|trivy|cdxgen|all]' >&2
  exit 2
fi
case_id="$1"
tool="${3:-all}"
case "$tool" in syft|trivy|cdxgen|all) ;; *) exit 2 ;; esac
script_dir="$(cd "$(dirname "$0")" && pwd)"
tools="$(realpath "${OSFY_TOOLS_DIR:-$PWD/tools}")"
mkdir "$2"
out="$(realpath "$2")"
mkdir "$out/evidence" "$out/work" "$out/work/"{home,tmp,cache,config,docker}
e="$out/evidence"
w="$out/work"
case "$case_id" in
  arangodb)
    image='docker.io/library/arangodb@sha256:3bbe8ad850776d9709c6f6bb5a1f9e9a2c3eb6e6cc5f0a8d676c6d12b1defe32'
    config=sha256:6e9468a33638fc65f99967e431fa8f764a0867a9bf3292b2340bd3c280c11057
    layer_bytes=614596096
    cdx_budget=5066719232
    ;;
  spark)
    image='docker.io/library/spark@sha256:7e8d9d0b98bac4c7d1c681306af9e238a7953f21996a271bd8e391e091c4b868'
    config=sha256:2952650496a78e5f0d3641b89632987b407e71397c8b30dd06db45f96e3b4097
    layer_bytes=1346363392
    cdx_budget=6592397312
    ;;
  *) exit 2 ;;
esac

timestamp() { date -u +%FT%TZ; }
finish() {
  local rc=$?
  printf '%s\t%s\n' "$(timestamp)" "$rc" > "$e/finish.tsv"
  exit "$rc"
}
trap finish EXIT
printf '%s\t%s\t%s\t%s\n' "$(timestamp)" "$case_id" "$tool" "$image" > "$e/start.tsv"
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 ]]
run() {
  local step="$1"
  shift
  local rc=0
  { printf '%s\t%s\t' "$(timestamp)" "$step"; printf '%q ' "$@"; printf '\n'; } >> "$e/commands.tsv"
  "$@" > "$e/$step.stdout.log" 2> "$e/$step.stderr.log" || rc=$?
  printf '%s\t%s\t%s\n' "$(timestamp)" "$step" "$rc" >> "$e/status.tsv"
  if (( rc != 0 )); then
    printf '%s failed (exit %s). Logs are in %s\n' "$step" "$rc" "$e" >&2
  fi
  return "$rc"
}
check_space() {
  local phase="$1" path="$2" required="$3" available inodes
  available="$(df -PB1 "$path" | awk 'NR==2 {print $4}')"
  inodes="$(df -Pi "$path" | awk 'NR==2 {print $4}')"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$(timestamp)" "$phase" "$path" "$available" "$required" "$inodes" >> "$e/storage.tsv"
  if (( available < required )); then
    printf '%s: %s has %s bytes free, requires %s bytes under the storage budget\n' "$phase" "$path" "$available" "$required" >&2
    return 1
  fi
}

export DOCKER_CONFIG="$w/docker"
run docker_version docker version --format '{{.Client.Version}} {{.Client.APIVersion}} {{.Server.Version}} {{.Server.APIVersion}}'
read -r client client_api server server_api < "$e/docker_version.stdout.log"
for api in "$client_api" "$server_api"; do
  [[ "$(printf '%s\n' 1.48 "$api" | sort -V | head -1)" == 1.48 ]] || {
    echo "Docker client and server API 1.48+ required; found $client_api and $server_api." >&2
    exit 1
  }
done
run docker_storage docker info --format '{"Driver":{{json .Driver}},"DockerRootDir":{{json .DockerRootDir}},"DriverStatus":{{json .DriverStatus}}}'
docker_root="$(jq -er '.DockerRootDir' "$e/docker_storage.stdout.log")"
# df and stat can address /var/lib even when an unprivileged runner cannot traverse the Docker root itself.
storage_path() {
  local path="$1"
  if df -PB1 "$path" >/dev/null 2>&1; then
    printf '%s\n' "$path"
  else
    # Resolve the actual mount using privileged read-only queries, never by assuming its parent filesystem.
    sudo -n df -PB1 "$path" | awk 'NR==2 {print $6}'
  fi
}
docker_mount="$(storage_path "$docker_root")"
containerd_mount="$docker_mount"
if jq -e 'any(.DriverStatus[]?[]?; test("containerd";"i"))' "$e/docker_storage.stdout.log" >/dev/null; then
  containerd_mount="$(storage_path /var/lib/containerd)"
fi
workspace_device="$(stat -c %d "$w")"
declare -A checked=()
reserve=$((2 * 1024**3))
daemon_budget=$((2 * layer_bytes + 512 * 1024**2))
# The current reference archives have uncompressed layers. Reserve two copies plus overhead
# for Docker and a separate save/archive and scanner extraction budget.
archive_budget=$((layer_bytes + 128 * 1024**2))
scan_budget=$((reserve + 2 * archive_budget + 384 * 1024**2))
if [[ "$tool" == cdxgen || "$tool" == all ]]; then scan_budget="$cdx_budget"; fi
java_budget=0
if [[ "$case_id" == spark && ( "$tool" == trivy || "$tool" == all ) ]]; then
  cp "$script_dir/trivy-java-manifest.json" "$e/trivy-java-manifest.json"
  manifest_sha="$(sha256sum "$e/trivy-java-manifest.json" | cut -d' ' -f1)"
  [[ "$manifest_sha" == '610d623b8cf88b9bf77282d008abf9573ef42e50825a07941703c0e31dd857b3' ]]
  java_compressed="$(jq -er '.layers | select(length==1) | .[0].size' "$e/trivy-java-manifest.json")"
  java_file_limit=$((2 * 1024**3))
  java_budget=$((java_compressed + java_file_limit + 128 * 1024**2))
fi
before_pull=$((scan_budget + java_budget))
for mount in "$docker_mount" "$containerd_mount"; do
  device="$(stat -c %d "$mount" 2>/dev/null || sudo -n stat -c %d "$mount")"
  [[ -z "${checked[$device]:-}" ]] || continue
  checked[$device]=1
  if [[ "$device" == "$workspace_device" ]]; then
    before_pull=$((before_pull + daemon_budget))
  else
    check_space pre-pull-daemon "$mount" "$((daemon_budget + reserve))"
  fi
done
check_space pre-pull-work "$w" "$before_pull"
if [[ "$tool" == cdxgen || "$tool" == all ]]; then
  run offline_preflight sudo -n unshare --net -- setpriv --reuid "$(id -u)" --regid "$(id -g)" --init-groups true
fi

run pull docker pull --platform linux/amd64 "$image"
run inspect docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}} {{json .RepoDigests}}' "$image"
read -r observed platform repo_refs < "$e/inspect.stdout.log"
[[ "$observed" == "$config" && "$platform" == linux/amd64 ]]
jq -en --arg pin "${image#docker.io/library/}" --argjson refs "$repo_refs" \
  '$refs | any(. == $pin or endswith("/" + $pin))' >/dev/null
check_space pre-save "$w" "$((scan_budget + java_budget))"
archive="$w/image.tar"
# RLIMIT_FSIZE applies to the CLI that writes this archive. Daemon storage is separately preflighted.
run save prlimit --fsize="$archive_budget" -- docker image save --platform linux/amd64 -o "$archive" "$image"
(cd "$w" && sha256sum image.tar) > "$e/archive.sha256"
printf '%s\n' "$(stat -c %s "$archive")" > "$e/archive.bytes"
check_space post-save "$w" "$((scan_budget - archive_budget + java_budget))"

export HOME="$w/home" TMPDIR="$w/tmp" XDG_CACHE_HOME="$w/cache" XDG_CONFIG_HOME="$w/config"
export SYFT_CHECK_FOR_APP_UPDATE=false SYFT_CACHE_DIR="$w/cache/syft"
export CDXGEN_TEMP_DIR="$w/tmp/cdxgen" CDXGEN_CACHE_DIR="$w/cache/cdxgen"
export FETCH_LICENSE=false SEARCH_MAVEN_ORG=false
printf '{}\n' > "$e/syft.yaml"
printf '{}\n' > "$e/trivy.yaml"

if [[ "$tool" == syft || "$tool" == all ]]; then
  check_space pre-syft "$w" "$((scan_budget - archive_budget))"
  run syft "$tools/syft" scan "docker-archive:$archive" -c "$e/syft.yaml" --platform linux/amd64 -o "cyclonedx-json@1.7=$e/syft.json"
fi
if [[ "$tool" == trivy || "$tool" == all ]]; then
  check_space pre-trivy "$w" "$((scan_budget - archive_budget + java_budget))"
  if [[ "$case_id" == spark ]]; then
    run trivy_java prlimit --fsize="$java_file_limit" -- "$tools/trivy" image --config "$e/trivy.yaml" \
      --cache-dir "$w/cache/trivy" --download-java-db-only --skip-version-check --disable-telemetry \
      --java-db-repository "ghcr.io/aquasecurity/trivy-java-db@sha256:$manifest_sha"
    cp "$w/cache/trivy/java-db/metadata.json" "$e/trivy-java-metadata.json"
    (cd "$w/cache/trivy/java-db" && sha256sum trivy-java.db) > "$e/trivy-java.sha256"
  fi
  check_space pre-trivy-scan "$w" "$((scan_budget - archive_budget))"
  run trivy "$tools/trivy" image --input "$archive" --format cyclonedx --output "$e/trivy.json" \
    --cache-dir "$w/cache/trivy" --config "$e/trivy.yaml" --skip-db-update --skip-java-db-update \
    --skip-version-check --disable-telemetry --no-progress
fi
if [[ "$tool" == cdxgen || "$tool" == all ]]; then
  check_space pre-cdxgen "$w" "$((scan_budget - archive_budget))"
  # A network namespace matches the offline local scan. Execute cdxgen with the caller's UID.
  run cdxgen sudo -n unshare --net -- setpriv --reuid "$(id -u)" --regid "$(id -g)" --init-groups \
    env "HOME=$HOME" "TMPDIR=$TMPDIR" "XDG_CACHE_HOME=$XDG_CACHE_HOME" "XDG_CONFIG_HOME=$XDG_CONFIG_HOME" \
    "CDXGEN_TEMP_DIR=$CDXGEN_TEMP_DIR" "CDXGEN_CACHE_DIR=$CDXGEN_CACHE_DIR" \
    FETCH_LICENSE=false SEARCH_MAVEN_ORG=false \
    "$tools/cdxgen" "$archive" --type docker --spec-version 1.7 --output "$e/cdxgen.json" \
    --no-install-deps --no-progress --color never --verbose
fi
check_space post-scan "$w" "$reserve"
(cd "$e" && sha256sum ./*.json > scan-files.sha256)
