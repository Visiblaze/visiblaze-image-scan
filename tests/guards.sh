#!/usr/bin/env bash
#
# Guard tests for the image-scan action wrapper.
#
# These run the REAL script out of action.yml rather than a copy of its logic, because a test that
# re-implements the guard it is testing passes whether or not the guard still exists.
#
# The scanner and syft are stubs served from a fake release over file://, with pins overridden
# through ACTION_PATH, so the actual download and digest paths run. The stub scanner writes the
# files the real one would and exits with the code each test asks for, which is what exercises the
# action's own logic: its guards, the integrity-versus-availability split, and the exit-code mapping.
#
# NOT covered: the real scanner, a real verdict and cosign. Those are exercised end to end on the
# private testbed and by the post-release smoke run.
#
# Usage: tests/guards.sh   (PYTHON=... to pick a python3 that has PyYAML)
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd -P)"
ACTION="${HERE}/../action.yml"
PY="${PYTHON:-python3}"
SCRIPT="$(mktemp)"
WORKROOT="$(mktemp -d)"
trap 'rm -rf "$SCRIPT" "$WORKROOT"' EXIT

"$PY" - "$ACTION" "$SCRIPT" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
open(sys.argv[2], "w").write("#!/usr/bin/env bash\n" + d["runs"]["steps"][0]["run"])
PY

# Linux builds only, so the platform gate fires first on any other host. Stubbed so the guards
# after it are reachable; the gate itself is checked at the end.
STUB="${WORKROOT}/stub"; mkdir -p "$STUB"
cat > "${STUB}/uname" <<'EOS'
#!/bin/sh
case "$1" in
  -m) echo "${STUB_ARCH:-x86_64}" ;;
  *)  echo "${STUB_OS:-Linux}" ;;
esac
EOS
chmod +x "${STUB}/uname"

# ── A fake release: the stub scanner and a stub syft ──
REL="${WORKROOT}/rel/v9.9.9"; mkdir -p "$REL" "${WORKROOT}/bin"
cat > "${WORKROOT}/bin/visiblaze-image" <<'EOS'
#!/usr/bin/env bash
echo "$1" >> "${STUB_LOG}"
cmd="$1"; shift
out=""; sbom=""; vo=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift ;;
    --sbom-out) sbom="$2"; shift ;;
    --verdict-out) vo="$2"; shift ;;
  esac
  shift
done
case "$cmd" in
  scan)
    if [ -n "${STUB_MULTI:-}" ]; then
      # A multi-platform image: --out lists the platforms, and no SBOM is written at --sbom-out.
      printf '{"kind":"visiblaze-image-platforms","schema_version":1,"index_digest":"sha256:%064d","scans":[{"platform":"linux/amd64","config_digest":"sha256:%064d","payload":"scan.linux-amd64.json"},{"platform":"linux/arm64","config_digest":"sha256:%064d","payload":"scan.linux-arm64.json"}]}' 9 7 8 > "$out"
    else
      printf '{"subject":{"config_digest":"sha256:%064d"}}' 7 > "$out"
      echo '{"bomFormat":"CycloneDX"}' > "$sbom"
    fi
    exit "${STUB_SCAN_RC:-0}" ;;
  submit)
    if [ -n "${STUB_DECISION:-}" ]; then
      printf '{"scan_id":"scan-1","status":"ready","decision":"%s","withheld":"%s","counts":{"image_vuln":{"critical":1,"high":2}}}' \
        "$STUB_DECISION" "${STUB_WITHHELD:-}" > "$vo"
    fi
    exit "${STUB_SUBMIT_RC:-0}" ;;
esac
EOS
chmod +x "${WORKROOT}/bin/visiblaze-image"
printf '#!/bin/sh\necho syft 1.45.0\n' > "${WORKROOT}/bin/syft"; chmod +x "${WORKROOT}/bin/syft"
tar -czf "${REL}/visiblaze-image_v9.9.9_linux_amd64.tar.gz" -C "${WORKROOT}/bin" visiblaze-image
tar -czf "${WORKROOT}/rel/syft.tar.gz" -C "${WORKROOT}/bin" syft
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'; }
GOOD_SCANNER="$(sha "${REL}/visiblaze-image_v9.9.9_linux_amd64.tar.gz")"
GOOD_SYFT="$(sha "${WORKROOT}/rel/syft.tar.gz")"
# cosign stand-in: says pass unless COSIGN_FAIL is set. A real Sigstore check needs a real release.
printf '#!/bin/sh\n[ -n "${COSIGN_FAIL:-}" ] && exit 1\nexit 0\n' > "${WORKROOT}/rel/cosign"; chmod +x "${WORKROOT}/rel/cosign"
GOOD_COSIGN="$(sha "${WORKROOT}/rel/cosign")"
echo '{}' > "${REL}/visiblaze-image_v9.9.9_linux_amd64.tar.gz.sigstore.json"

# pins <scanner-version> <scanner-sha> <syft-sha> [extra lines...]
pins() {
  mkdir -p "${WORKROOT}/actdir"
  { echo "SCANNER_BASE_URL=file://${WORKROOT}/rel"
    echo "SCANNER_VERSION=${1}"
    echo "SCANNER_SHA256_LINUX_AMD64=${2}"
    echo "SCANNER_SHA256_LINUX_ARM64=${2}"
    echo "SCANNER_SIGNED=${PIN_SIGNED:-true}"
    echo "SCANNER_CERT_IDENTITY_REGEXP='^https://example[.]invalid/wf[.]yml@refs/heads/(main|dev)\$'"
    echo "SCANNER_CERT_OIDC_ISSUER=https://token.actions.githubusercontent.com"
    echo "COSIGN_URL_LINUX_AMD64=file://${WORKROOT}/rel/cosign"
    echo "COSIGN_URL_LINUX_ARM64=file://${WORKROOT}/rel/cosign"
    echo "COSIGN_SHA256_LINUX_AMD64=${PIN_COSIGN_SHA:-$GOOD_COSIGN}"
    echo "COSIGN_SHA256_LINUX_ARM64=${PIN_COSIGN_SHA:-$GOOD_COSIGN}"
    echo "SYFT_VERSION=1.45.0"
    echo "SYFT_URL_LINUX_AMD64=file://${WORKROOT}/rel/syft.tar.gz"
    echo "SYFT_URL_LINUX_ARM64=file://${WORKROOT}/rel/syft.tar.gz"
    echo "SYFT_SHA256_LINUX_AMD64=${3}"
    echo "SYFT_SHA256_LINUX_ARM64=${3}"
    echo 'ALLOWED_API_ORIGINS="https://ingest.visiblaze.test"'
    shift 3
    for extra in "$@"; do echo "$extra"; done
  } > "${WORKROOT}/actdir/pins.env"
}

ARCHIVE="${WORKROOT}/image.tar"; : > "$ARCHIVE"
PASS=0; FAIL=0

# run <name> <want-exit> <want-substring> [VAR=val ...]
run() {
  local name="$1" want_rc="$2" want_out="$3"; shift 3
  local out rc gho="${WORKROOT}/gho.$RANDOM"
  : > "$gho"; : > "${WORKROOT}/stub.log"
  out="$(env PATH="${STUB}:$PATH" GITHUB_OUTPUT="$gho" RUNNER_TEMP="${WORKROOT}/rt" \
        STUB_LOG="${WORKROOT}/stub.log" \
        IN_IMAGE="docker-archive:${ARCHIVE}" IN_TENANT=t IN_API="https://ingest.visiblaze.test" \
        IN_REPO_KEY= IN_PLATFORM= IN_NAME= IN_VERDICT_TIMEOUT=120s IN_FAIL_ON_ERROR=false \
        IN_DRY_RUN=false IN_SARIF_OUTPUT= IN_DOCKERFILE= ACTION_PATH="${WORKROOT}/actdir" GH_REPO_ID=1 \
        GH_WORKSPACE="${WORKROOT}" ACTIONS_ID_TOKEN_REQUEST_URL=https://tok.example/x "$@" bash "$SCRIPT" 2>&1)"
  rc=$?
  LAST_GHO="$gho"
  if [ "$rc" != "$want_rc" ] || ! printf '%s' "$out" | grep -q -- "$want_out"; then
    printf '  FAIL  %s\n        exit=%s (want %s)\n        out=%s\n' \
      "$name" "$rc" "$want_rc" "$(printf '%s' "$out" | tail -2)"
    FAIL=$((FAIL+1)); return 1
  fi
  printf '  ok    %s\n' "$name"
  PASS=$((PASS+1))
}
# output <key>: the last value the run wrote for an output.
output() { grep "^${1}=" "$LAST_GHO" | tail -1 | cut -d= -f2-; }
expect_output() {
  local key="$1" want="$2" got
  got="$(output "$key")"
  if [ "$got" != "$want" ]; then
    printf '  FAIL  output %s=%s (want %s)\n' "$key" "$got" "$want"; FAIL=$((FAIL+1)); return 1
  fi
}
submitted() { grep -q '^submit$' "${WORKROOT}/stub.log"; }

echo "input and pin guards"
pins v9.9.9 "$GOOD_SCANNER" "$GOOD_SYFT"
run "a junk boolean is refused"            1 "dry-run must be true or false" IN_DRY_RUN=maybe
pins UNSET "$GOOD_SCANNER" "$GOOD_SYFT"
run "an unpinned scanner is refused"       1 "SCANNER_VERSION is unset"
pins v9.9.9 "$GOOD_SCANNER" UNSET
run "an unpinned syft is refused"          1 "SYFT_SHA256_LINUX_AMD64 is unset"
pins v9.9.9 "$GOOD_SCANNER" "$GOOD_SYFT"
run "plain http is refused"                1 "must be https" IN_API=http://ingest.visiblaze.test
run "an origin not in pins.env is refused" 1 "is not one this action permits" IN_API=https://evil.example.com/v1/image/scans
run "a missing archive is refused"         1 "does not exist" IN_IMAGE="docker-archive:${WORKROOT}/nope.tar"
run "a malformed image is refused"         1 "must be docker-archive" "IN_IMAGE=has a space"
pins v9.9.9 "$GOOD_SCANNER" "$GOOD_SYFT" "COSIGN_URL_LINUX_AMD64="
run "signing on without cosign pins is refused" 1 "COSIGN_URL_LINUX_AMD64 is unset"
PIN_SIGNED=false pins v9.9.9 "$GOOD_SCANNER" "$GOOD_SYFT"
run "a pins.env that does not require the signature is refused" 1 "refusing to run an unsigned scanner"
pins v9.9.9 "$GOOD_SCANNER" "$GOOD_SYFT"
run "a signature that does not verify is fatal, even fail-open" 1 "signature verification FAILED" COSIGN_FAIL=1
PIN_COSIGN_SHA="$(printf '%064d' 0)" pins v9.9.9 "$GOOD_SCANNER" "$GOOD_SYFT"
run "a tampered cosign never runs" 1 "checksum mismatch for cosign"
pins v9.9.9 "$GOOD_SCANNER" "$GOOD_SYFT"
run "a verdict-timeout that is not a duration is refused" 1 "verdict-timeout must be a Go duration" IN_VERDICT_TIMEOUT=120
run "a verdict-timeout in minutes is accepted" 0 "scanned" IN_VERDICT_TIMEOUT=5m IN_DRY_RUN=true

echo "paths"
OUTSIDE="$(mktemp -d)"; : > "${OUTSIDE}/other.tar"
run "an archive outside the checkout and RUNNER_TEMP is refused" 1 "outside the checkout and the job's temp directory" \
  "IN_IMAGE=docker-archive:${OUTSIDE}/other.tar" GH_WORKSPACE="${WORKROOT}/ws-only"
mkdir -p "${WORKROOT}/ws-only" "${WORKROOT}/rt"; : > "${WORKROOT}/rt/saved.tar"
run "an archive in RUNNER_TEMP is accepted" 0 "scanned" "IN_IMAGE=docker-archive:${WORKROOT}/rt/saved.tar" \
  GH_WORKSPACE="${WORKROOT}/ws-only" IN_DRY_RUN=true
ln -sf "${OUTSIDE}/other.tar" "${WORKROOT}/ws-only/link.tar"
run "an archive symlink is refused" 1 "is a symlink" "IN_IMAGE=docker-archive:${WORKROOT}/ws-only/link.tar" GH_WORKSPACE="${WORKROOT}/ws-only"
ln -sfn "$OUTSIDE" "${WORKROOT}/ws-only/rep"
run "sarif-output through a directory symlink is refused" 1 "resolves outside the checkout" IN_SARIF_OUTPUT=rep/x.sarif \
  "IN_IMAGE=docker-archive:${WORKROOT}/rt/saved.tar" GH_WORKSPACE="${WORKROOT}/ws-only"
ln -sf "${OUTSIDE}/victim" "${WORKROOT}/ws-only/s.sarif"
run "sarif-output at a symlink is refused" 1 "is a symlink in the checkout" IN_SARIF_OUTPUT=s.sarif \
  "IN_IMAGE=docker-archive:${WORKROOT}/rt/saved.tar" GH_WORKSPACE="${WORKROOT}/ws-only"
run "sarif-output with .. is refused" 1 "must be a relative path" IN_SARIF_OUTPUT=../x.sarif
if run "a plain sarif-output is written inside the workspace" 0 "scanned" IN_SARIF_OUTPUT=out.sarif IN_DRY_RUN=true; then
  expect_output sarif-file "${WORKROOT}/out.sarif"
fi
rm -rf "$OUTSIDE"

echo "fork pull requests"
FORK=(GH_EVENT=pull_request GH_REPOSITORY=o/r PR_HEAD_REPO=fork/r ACTIONS_ID_TOKEN_REQUEST_URL=)
if run "a fork PR is scanned, not sent, and reported unjudged" 0 "comes from a fork" "${FORK[@]}"; then
  expect_output status no-verdict
  submitted && { echo "  FAIL  a fork PR submitted"; FAIL=$((FAIL+1)); }
fi
run "a fork PR with fail-on-error fails, as any unjudged image does" 1 "comes from a fork" "${FORK[@]}" IN_FAIL_ON_ERROR=true

echo "integrity"
pins v9.9.9 "$(printf '%064d' 0)" "$GOOD_SYFT"
run "a tampered scanner never runs, even fail-open" 1 "checksum mismatch for visiblaze-image_v9.9.9_linux_amd64.tar.gz"
pins v9.9.9 "$GOOD_SCANNER" "$(printf '%064d' 0)"
run "a tampered syft never runs, even fail-open" 1 "checksum mismatch for syft.tar.gz"

echo "verdicts and exit codes"
pins v9.9.9 "$GOOD_SCANNER" "$GOOD_SYFT"
run "a dry run scans and sends nothing"    0 "dry run" IN_DRY_RUN=true
expect_output status dry-run
expect_output config-digest "sha256:$(printf '%064d' 7)"
if submitted; then echo "  FAIL  a dry run called submit"; FAIL=$((FAIL+1)); fi

rm -f "${WORKROOT}/rt/visiblaze-image/sbom.cdx.json"
run "a multi-platform image reports every platform"  0 "dry run" IN_DRY_RUN=true STUB_MULTI=1
expect_output config-digest "sha256:$(printf '%064d' 7),sha256:$(printf '%064d' 8)"
expect_output index-digest "sha256:$(printf '%064d' 9)"
if [ -n "$(output sbom-file)" ]; then echo "  FAIL  sbom-file names a file a multi-platform scan does not write"; FAIL=$((FAIL+1)); fi

run "a pass continues the job"             0 "fetching syft" STUB_DECISION=pass
expect_output status pass; expect_output blocks false; expect_output scan-id scan-1; expect_output critical 1

run "a withheld fail continues the job"    0 "fetching syft" STUB_DECISION=fail STUB_WITHHELD=blocking_off
expect_output status withheld

run "a blocking verdict fails the job"     2 "blocked by this repository's policy" STUB_DECISION=fail STUB_SUBMIT_RC=2
expect_output status blocked; expect_output blocks true

run "a block ignores fail-on-error=false"  2 "blocked" STUB_DECISION=fail STUB_SUBMIT_RC=2 IN_FAIL_ON_ERROR=false

run "no verdict warns by default"          0 "no verdict arrived" STUB_SUBMIT_RC=3
expect_output status no-verdict
run "no verdict fails with fail-on-error"  1 "no verdict arrived" STUB_SUBMIT_RC=3 IN_FAIL_ON_ERROR=true

run "a refused submission warns by default" 0 "the submission failed (exit 1)" STUB_SUBMIT_RC=1
expect_output status error
run "a refused submission fails with fail-on-error" 1 "the submission failed" STUB_SUBMIT_RC=1 IN_FAIL_ON_ERROR=true

run "a failed scan is availability, not a pass" 0 "the scan failed" STUB_SCAN_RC=1
expect_output status error
if submitted; then echo "  FAIL  a failed scan was submitted"; FAIL=$((FAIL+1)); fi

echo "availability and platform"
pins v9.9.10 "$GOOD_SCANNER" "$GOOD_SYFT"
run "a download that did not happen is availability" 0 "could not download visiblaze-image_v9.9.10"
pins v9.9.9 "$GOOD_SCANNER" "$GOOD_SYFT"
run "a non-Linux runner is refused as availability" 0 "Linux builds only" STUB_OS=Darwin

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
