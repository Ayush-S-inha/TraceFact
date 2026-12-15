#!/usr/bin/env bash
set -euo pipefail

cleanup=false
if [[ "${1:-}" == "--cleanup" ]]; then
  cleanup=true
elif [[ $# -gt 0 ]]; then
  echo "Usage: $0 [--cleanup]" >&2
  exit 2
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
binary_dir=""
for candidate in "$repo_root/target/release" "$repo_root/target/debug" "$repo_root"; do
  if [[ -x "$candidate/tracefact" && -x "$candidate/tracefact_demo" ]]; then
    binary_dir="$candidate"
    break
  fi
done
if [[ -z "$binary_dir" ]]; then
  echo "TraceFact binaries are missing. Run: cargo build --bins" >&2
  exit 1
fi

profile="$(mktemp -d "${TMPDIR:-/tmp}/tracefact_demo.XXXXXX")"
profile="$(cd "$profile" && pwd)"
old_xdg_data_home="${XDG_DATA_HOME-}"
had_xdg_data_home="${XDG_DATA_HOME+x}"
restore_env() {
  if [[ "$had_xdg_data_home" == x ]]; then
    export XDG_DATA_HOME="$old_xdg_data_home"
  else
    unset XDG_DATA_HOME
  fi
}
trap restore_env EXIT

export XDG_DATA_HOME="$profile/data"
mkdir -p "$XDG_DATA_HOME"

demo_output="$("$binary_dir/tracefact_demo")"
printf '%s\n' "$demo_output"
run_id="$(printf '%s\n' "$demo_output" | sed -n 's/^RUN_ID=//p' | head -n 1)"
if [[ -z "$run_id" ]]; then
  echo "The demo executable did not report a run ID." >&2
  exit 1
fi

"$binary_dir/tracefact" history
"$binary_dir/tracefact" inspect "$run_id"
mkdir -p "$profile/exports"
export_path="$profile/exports/tracefact_demo_evidence.json"
"$binary_dir/tracefact" export "$run_id" "$export_path"

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$export_path"
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 "$export_path"
else
  echo "SHA-256 utility not found; checksum was not calculated." >&2
fi

echo "Demo data and export: $profile"
if [[ "$cleanup" == true ]]; then
  rm -rf -- "$profile"
  echo "Isolated demo data removed."
else
  echo "Remove the isolated demo data after inspection with:"
  printf '  rm -rf -- %q\n' "$profile"
fi
