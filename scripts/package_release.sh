#!/usr/bin/env bash
set -euo pipefail

force=false
if [[ "${1:-}" == "--force" ]]; then
  force=true
elif [[ $# -gt 0 ]]; then
  echo "Usage: $0 [--force]" >&2
  exit 2
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/.." && pwd)"
cd "$repo_root"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "This script must run on Linux." >&2
  exit 1
fi
if [[ "$(uname -m)" != "x86_64" ]]; then
  echo "Only native Linux x86_64 packaging is configured. Detected: $(uname -m)" >&2
  exit 1
fi

for tool in cargo rustc node npm tar sha256sum; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "Required tool is not available on PATH: $tool" >&2
    exit 1
  fi
done

version="$(sed -n 's/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' Cargo.toml | head -n 1)"
if [[ -z "$version" ]]; then
  echo "Could not read the package version from Cargo.toml." >&2
  exit 1
fi

output_root="$repo_root/target/release-packages"
archive_name="tracefact_v${version}_linux_x86_64.tar.gz"
archive_path="$output_root/$archive_name"
checksum_path="$archive_path.sha256"
mkdir -p "$output_root"

if [[ -e "$archive_path" || -e "$checksum_path" ]]; then
  if [[ "$force" != true ]]; then
    echo "The release archive already exists. Use --force to replace: $archive_path" >&2
    exit 1
  fi
  rm -f -- "$archive_path" "$checksum_path"
fi

stage_root="$(mktemp -d "${TMPDIR:-/tmp}/tracefact_release.XXXXXX")"
cleanup() {
  rm -rf -- "$stage_root"
}
trap cleanup EXIT

echo "=== Install frontend build dependency ==="
npm --prefix ./web install --no-package-lock --no-audit --no-fund

echo "=== Build TypeScript frontend ==="
npm --prefix ./web run build
test -s web/dist/app.js || {
  echo "The TypeScript build did not produce web/dist/app.js." >&2
  exit 1
}

echo "=== Check Rust formatting ==="
cargo fmt --all --check

echo "=== Check all Rust targets ==="
cargo check --all-targets

echo "=== Run all Rust target tests ==="
cargo test --all-targets

echo "=== Build debug binaries ==="
cargo build --bins

echo "=== Build release binaries ==="
cargo build --release --bins

echo "=== Run Linux synthetic demo smoke test ==="
bash ./scripts/run_demo.sh --cleanup

echo "=== Check recovery confirmation guard ==="
recovery_output="$(target/release/tracefact_recover packaging-guard-check --not-confirmed 2>&1)" && recovery_status=0 || recovery_status=$?
if [[ "$recovery_status" -ne 1 ]] || ! grep -Fq 'Recovery requires --confirm-stopped' <<<"$recovery_output"; then
  echo "The recovery utility did not enforce its --confirm-stopped safety argument." >&2
  exit 1
fi

echo "=== Check main CLI recovery confirmation guard ==="
main_recovery_output="$(target/release/tracefact recover packaging-guard-check 2>&1)" && main_recovery_status=0 || main_recovery_status=$?
if [[ "$main_recovery_status" -ne 1 ]] || ! grep -Fq 'Recovery requires --confirm-stopped' <<<"$main_recovery_output"; then
  echo "The main CLI recovery command did not enforce its --confirm-stopped safety argument." >&2
  exit 1
fi

for file in target/release/tracefact target/release/tracefact_recover target/release/tracefact_ui LICENSE NOTICE README.md; do
  if [[ ! -f "$file" ]]; then
    echo "Required release file is missing: $file" >&2
    exit 1
  fi
done

cp target/release/tracefact "$stage_root/tracefact"
cp target/release/tracefact_recover "$stage_root/tracefact_recover"
cp target/release/tracefact_ui "$stage_root/tracefact_ui"
cp LICENSE NOTICE README.md "$stage_root/"

cat > "$stage_root/RELEASE_README.txt" <<'RELEASE_README'
TraceFact PACKAGE_VERSION
Linux x86_64 native release package

Files:
- tracefact: command-line interface
- tracefact_recover: recovery utility for interrupted runs
- tracefact_ui: local interface for read-only inspection with embedded frontend assets
- LICENSE and NOTICE: project licensing
- README.md: project overview and usage

Quick start:
1. Run: ./tracefact doctor
2. Run: ./tracefact_ui
3. Open the exact http://127.0.0.1 URL printed by tracefact_ui.
4. Press Ctrl+C in the UI process to stop the local server.

Recovery for interrupted runs:
- Main CLI: ./tracefact recover <run_id> --confirm-stopped
- Standalone alternative: ./tracefact_recover <run_id> --confirm-stopped
- The confirmation flag is an operator assertion. TraceFact cannot independently
  verify that the original collector process has stopped.
- Recovery preserves stored events, rebuilds the Runtime Passport, and marks
  the run interrupted. It does not make incomplete evidence a completed run or
  make it eligible as a completed baseline.
- Do not run recovery while the original collector is still active.

The UI frontend is embedded in tracefact_ui. Node.js and a web build are not
required on the target machine.

Platform and collection boundaries:
- This archive contains a native Linux x86_64 build.
- Process, TCP, filesystem, and module collectors are available only on Windows.
  This build does not claim equivalent Linux live collection.
- Local storage permissions and access to monitored paths depend on the host user
  and filesystem. Review each run's coverage summary and limitations.
- Evidence exports may contain process identifiers, executable names, endpoint
  addresses and ports, loaded module paths, and selected filesystem paths.
  Inspect exports before sharing them.
- Missing observations do not prove that behaviour did not occur.

This package build runs the automated test suite and synthetic Linux demo smoke
test. It does not establish Linux live collector support.
RELEASE_README
sed -i "s/PACKAGE_VERSION/$version/" "$stage_root/RELEASE_README.txt"

(
  cd "$stage_root"
  for file in LICENSE NOTICE README.md RELEASE_README.txt tracefact tracefact_recover tracefact_ui; do
    sha256sum "$file"
  done
) > "$stage_root/SHA256SUMS.txt"

tar -czf "$archive_path" -C "$stage_root" .
gzip -t "$archive_path"

archive_entries="$(tar -tzf "$archive_path")"
for required in "./tracefact" "./tracefact_recover" "./tracefact_ui" "./RELEASE_README.txt" "./SHA256SUMS.txt"; do
  if ! printf '%s\n' "$archive_entries" | grep -Fxq "$required"; then
    echo "Release archive is missing required entry: $required" >&2
    exit 1
  fi
done

(
  cd "$output_root"
  sha256sum "$archive_name" > "$archive_name.sha256"
  sha256sum -c "$archive_name.sha256"
)

echo
echo "Release archive created:"
echo "$archive_path"
sha256sum "$archive_path"
echo "Frontend assets are embedded in tracefact_ui."
