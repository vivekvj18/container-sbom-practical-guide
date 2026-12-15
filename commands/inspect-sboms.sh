#!/usr/bin/env bash
set -euo pipefail
if (( $# == 0 )); then echo "Usage: $0 SBOM.json [...]" >&2; exit 2; fi
for bom in "$@"; do
  jq -ce --arg file "$(basename "$bom")" '
    def locators:
      [
        (.properties[]? | select(.name | test("^(syft:location:[0-9]+:path|internal:SrcFile|aquasecurity:trivy:FilePath)$"; "i")) | .value),
        (.evidence.occurrences[]? | .location)
      ] | map(select(type == "string")) | unique;
    def evidence: {type,group,name,version,purl,locators:locators};
    select(.bomFormat == "CycloneDX" and ((.components // []) | type == "array")) |
    [.components[]? | recurse(.components[]?)] as $items |
    {
      file: $file,
      total: ($items | length),
      file_entries: ($items | map(select(.type == "file")) | length),
      non_file_entries: ($items | map(select(.type != "file")) | length),
      by_type: ($items | group_by(.type) | map({type:.[0].type,count:length})),
      compositions: (.compositions // []),
      arangodb: ($items | map(select((.purl // "" | split("?")[0]) == "pkg:generic/arangodb@3.12.13"
            or ((.name // "" | ascii_downcase | split("/")[-1]) | IN("arangodb","arangod","arangosh","arangobackup"))) | evidence)),
      spark_modules: ($items | map(select((.purl // "") | startswith("pkg:maven/org.apache.spark/")) | evidence)),
      spark_named_records: ($items | map(select((.name // "" | ascii_downcase) | IN("spark","apache spark","apache-spark")) | evidence)),
      spark_catalyst_4_3_0: ($items | map(select(
            ((.purl // "") | split("?")[0]) == "pkg:maven/org.apache.spark/spark-catalyst_2.13@4.3.0"
            or (.group == "org.apache.spark" and .name == "spark-catalyst_2.13" and .version == "4.3.0")) | evidence)),
      eggdrop: ($items | map(select((.name // "" | ascii_downcase) | test("(^|/)eggdrop(-1[.]10[.]2)?$")) | evidence))
    }' "$bom"
done
