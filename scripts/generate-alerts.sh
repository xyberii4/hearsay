#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ ! -v DATA_DIR && -f "$repo_root/.env" ]]; then
  source "$repo_root/.env"
fi
data="${DATA_DIR:?set DATA_DIR in .env or the environment}"
raw="$data/raw"
dest="$data/tools/zircolite"
hits="$data/hits"

zircolite_tag="v4.7.0"

[[ -d "$raw" ]] || {
  echo "no raw data in $raw; run scripts/fetch-raw.sh first" >&2
  exit 1
}

command -v uv >/dev/null || {
  echo "uv is not installed; it runs zircolite with its own libraries" >&2
  exit 1
}

if [[ -f "$dest/VERSION" && "$(<"$dest/VERSION")" == "$zircolite_tag" ]]; then
  echo "zircolite $zircolite_tag already installed: $dest"
else
  echo "zircolite: $zircolite_tag"
  rm -rf "$dest.partial"
  git -c advice.detachedHead=false clone --depth 1 --branch "$zircolite_tag" https://github.com/wagga40/Zircolite "$dest.partial"
  rm -rf "$dest.partial/.git"
  rm -rf "$dest"
  mv "$dest.partial" "$dest"

  uv sync --project "$dest" --python 3.13
  uv run --project "$dest" python "$dest/zircolite.py" --help >/dev/null
  echo "$zircolite_tag" >"$dest/VERSION"
fi

zircolite() {
  uv run --project "$dest" python "$dest/zircolite.py" "$@"
}

mkdir -p "$hits"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

ruleset="$hits/ruleset.json"
if [[ ! -f "$ruleset" ]]; then
  echo "converting sigma rules"
  sample="$(find "$raw/otrf" -name '*.json' | head -n 1)"
  (cd "$work" && zircolite --json-input --events "$sample" \
    --ruleset "$raw/sigma/rules/windows" \
    --pipeline sysmon --pipeline windows-logsources \
    --save-ruleset -o detections.json -l zircolite.log)
  mv "$work"/ruleset-*.json "$ruleset"
fi

detect() {
  local format="$1" log="$2"
  local rel="${log#"$raw"/}"
  local out="$hits/${rel%.*}.json"
  [[ -f "$out" ]] && return
  echo "detect: $rel"
  mkdir -p "$(dirname "$out")"
  (cd "$work" && zircolite "$format" --events "$log" --ruleset "$ruleset" \
    -o "$out.partial" -l zircolite.log >/dev/null)
  mv "$out.partial" "$out"
}

while IFS= read -r log; do
  detect --json-input "$log"
done < <(find "$raw/otrf" -name '*.json' | sort)

# some splunk logs are in older plain-text format zircolite cannot read
skipped=0
while IFS= read -r log; do
  if head -c 6 "$log" | grep -q '<Event'; then
    detect --xml-input "$log"
  else
    skipped=$((skipped + 1))
  fi
done < <(find "$raw/splunk" -name 'windows-*.log' | sort)

echo "skipped $skipped splunk logs in plain-text format"
echo "done: $hits"
