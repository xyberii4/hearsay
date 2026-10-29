#!/usr/bin/env bash
# downloads attack recordings and sigma rules into $data_dir/raw
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ ! -v DATA_DIR && -f "$repo_root/.env" ]]; then
  source "$repo_root/.env"
fi
raw="${DATA_DIR:?set DATA_DIR in .env or the environment}/raw"

command -v git-lfs >/dev/null || {
  echo "git-lfs is not installed; Splunk attack_data needs it" >&2
  exit 1
}

otrf_base="https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows"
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

# splunk logs are git lfs files, pull only techniques as raw/splunk/<technique>/
# COMMIT records which version was fetched
# to add technique, delete raw/splunk and re-run
splunk="$raw/splunk"
splunk_techniques=(T1003.001 T1053.005 T1059.001 T1105 T1547.001)
if [[ ! -d "$splunk" ]]; then
  clone="$splunk.clone"
  rm -rf "$clone"
  GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 https://github.com/splunk/attack_data "$clone"
  git -C "$clone" lfs install --local --skip-smudge
  include="$(printf 'datasets/attack_techniques/%s/,' "${splunk_techniques[@]}")"
  git -C "$clone" lfs pull --include="${include%,}"
  rm -rf "$splunk.partial"
  mkdir "$splunk.partial"
  for technique in "${splunk_techniques[@]}"; do
    mv "$clone/datasets/attack_techniques/$technique" "$splunk.partial/"
  done
  git -C "$clone" rev-parse HEAD >"$splunk.partial/COMMIT"
  mv "$splunk.partial" "$splunk"
  rm -rf "$clone"
fi

# sigma rules
sigma="$raw/sigma"
if [[ ! -d "$sigma" ]]; then
  rm -rf "$sigma.clone"
  git clone --depth 1 https://github.com/SigmaHQ/sigma "$sigma.clone"
  git -C "$sigma.clone" rev-parse HEAD >"$sigma.clone/COMMIT"
  rm -rf "$sigma.clone/.git"
  mv "$sigma.clone" "$sigma"
fi

echo "done: $raw"
