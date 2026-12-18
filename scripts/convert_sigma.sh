#!/usr/bin/env bash
# Convert every Sigma rule to a Splunk search with this lab's pipeline.
# Output: build/splunk/<rule>.spl (one file per rule) + build/splunk/ALL.spl
# Usage: scripts/convert_sigma.sh [sigma-cli command, default "sigma"]
set -euo pipefail
SIGMA="${1:-sigma}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/build/splunk"
rm -rf "$OUT" && mkdir -p "$OUT"

count=0
while IFS= read -r -d '' rule; do
  name="$(basename "$rule" .yml)"
  {
    # shellcheck disable=SC2016  # backticks are literal Splunk comment markers
    printf '``` generated from %s by sigma-cli (do not edit) ```\n' "${rule#"$ROOT"/}"
    $SIGMA convert -t splunk -p sysmon -p "$ROOT/pipelines/soclab_splunk.yml" "$rule"
  } > "$OUT/$name.spl"
  count=$((count + 1))
done < <(find "$ROOT/detections/sigma" -name '*.yml' -print0 | sort -z)

cat "$OUT"/*.spl > "$OUT/ALL.spl"
echo "Converted $count Sigma files into $OUT"
