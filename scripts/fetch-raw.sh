#!/usr/bin/env bash
# downloads attack recordings and sigma rules into $data_dir/raw
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ ! -v DATA_DIR && -f "$repo_root/.env" ]]; then
  source "$repo_root/.env"
fi
raw="${DATA_DIR:?set DATA_DIR in .env or the environment}/raw"

# fixed versions
otrf_commit="d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
splunk_commit="eac2f8f675ec31a6618003399dcc53641524e673"
sigma_commit="42478221b1a062411b8185732c82caa439271122"

command -v git-lfs >/dev/null || {
  echo "git-lfs is not installed; Splunk attack_data needs it" >&2
  exit 1
}

otrf_base="https://raw.githubusercontent.com/OTRF/Security-Datasets/$otrf_commit/datasets/atomic/windows"
otrf_recordings=(
  "T1003.001 credential_access/host/empire_mimikatz_logonpasswords"
  "T1003.001 credential_access/host/empire_mimikatz_lsadump_patch"
  "T1003.001 credential_access/host/rdp_interactive_taskmanager_lsass_dump"
  "T1003.001 credential_access/host/psh_lsass_memory_dump_comsvcs"
  "T1003.001 credential_access/host/cmd_lsass_memory_dumpert_syscalls"
  "T1053.005 persistence/host/empire_schtasks_creation_standard_user"
  "T1053.005 persistence/host/empire_schtasks_creation_execution_elevated_user"
  "T1053.005 lateral_movement/host/schtask_create"
  "T1053.005 lateral_movement/host/schtask_modification"
  "T1547.001 persistence/host/empire_persistence_registry_modification_run_keys_standard_user"
  "T1547.001 persistence/host/empire_persistence_registry_modification_run_keys_elevated_user"
  "T1059.001 execution/host/psh_powershell_httplistener"
  "T1105 defense_evasion/host/cmd_bitsadmin_download_psh_script"
)

for entry in "${otrf_recordings[@]}"; do
  read -r technique path <<<"$entry"
  dest="$raw/otrf/$technique/$(basename "$path")"
  [[ -d "$dest" ]] && continue
  echo "otrf: $technique $(basename "$path")"
  archive="$(mktemp)"
  curl -fsSL --retry 3 -o "$archive" "$otrf_base/$path.zip"
  rm -rf "$dest.partial"
  mkdir -p "$dest.partial"
  unzip -q "$archive" -d "$dest.partial"
  mv "$dest.partial" "$dest"
  rm "$archive"
done

clone_at() {
  local url="$1" commit="$2" dest="$3"
  rm -rf "$dest"
  git init -q "$dest"
  git -C "$dest" remote add origin "$url"
  git -C "$dest" fetch -q --depth 1 origin "$commit"
  git -C "$dest" -c advice.detachedHead=false checkout -q FETCH_HEAD
}

# splunk logs are git lfs files, pull only techniques as raw/splunk/<technique>/
# COMMIT records which version was fetched, a different pin fetches again
# to add technique, delete raw/splunk and re-run
splunk="$raw/splunk"
splunk_techniques=(T1003.001 T1053.005 T1059.001 T1105 T1547.001)
if [[ "$(cat "$splunk/COMMIT" 2>/dev/null)" != "$splunk_commit" ]]; then
  echo "splunk: $splunk_commit"
  clone="$splunk.clone"
  GIT_LFS_SKIP_SMUDGE=1 clone_at https://github.com/splunk/attack_data "$splunk_commit" "$clone"
  git -C "$clone" lfs install --local --skip-smudge
  include="$(printf 'datasets/attack_techniques/%s/,' "${splunk_techniques[@]}")"
  git -C "$clone" lfs pull --include="${include%,}"
  rm -rf "$splunk.partial"
  mkdir "$splunk.partial"
  for technique in "${splunk_techniques[@]}"; do
    mv "$clone/datasets/attack_techniques/$technique" "$splunk.partial/"
  done
  echo "$splunk_commit" >"$splunk.partial/COMMIT"
  rm -rf "$splunk"
  mv "$splunk.partial" "$splunk"
  rm -rf "$clone"
fi

# sigma rules
sigma="$raw/sigma"
if [[ "$(cat "$sigma/COMMIT" 2>/dev/null)" != "$sigma_commit" ]]; then
  echo "sigma: $sigma_commit"
  clone_at https://github.com/SigmaHQ/sigma "$sigma_commit" "$sigma.clone"
  rm -rf "$sigma.clone/.git"
  echo "$sigma_commit" >"$sigma.clone/COMMIT"
  rm -rf "$sigma"
  mv "$sigma.clone" "$sigma"
fi

echo "done: $raw"
