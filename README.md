# Container SBOM practical guide

## Article Authors

- Vivek Joshi
- Diksha Gupta
- Udit Tiwari
- Prof. B Thangaraju

International Institute of Information Technology Bangalore (IIIT-B).

This repository accompanies our OSFY article,
"What Your Container SBOM Might Be Missing — and How to Check",
prepared under the guidance of Prof. B Thangaraju.


Generate CycloneDX inventories for ArangoDB and Spark, then inspect package records, file records, Maven modules, source locators and composition declarations. The examples use the original pinned Linux/amd64 image content.

| Software | Immutable Docker Hub reference |
|---|---|
| ArangoDB 3.12.13 | docker.io/library/arangodb@sha256:3bbe8ad850776d9709c6f6bb5a1f9e9a2c3eb6e6cc5f0a8d676c6d12b1defe32 |
| Spark 4.3.0 | docker.io/library/spark@sha256:7e8d9d0b98bac4c7d1c681306af9e238a7953f21996a271bd8e391e091c4b868 |
| Eggdrop 1.10.2 | docker.io/library/eggdrop@sha256:415d2db1cd5cf377e4aa64d83eb9b2ac395c5daf41168cbbd68a18967b131959 |

The nine JSONs in [outputs](outputs/) were generated on **15 December 2026**. The six ArangoDB/Spark files are unchanged, byte-for-byte outputs from successful jobs on fresh GitHub-hosted Ubuntu 24.04 x64 runners. The three Eggdrop files are supplemental local-laptop samples, not clean-runner results; their existing export metadata is preserved. Each of the six hosted results has a successful CycloneDX 1.7 validation record. The [counts](results/component_counts.csv), [identification observations](results/identification_results.csv) and [hosted-run provenance and output hashes](results/clean-runner-provenance.csv) distinguish the execution environments.

The hosted results come from two runs: [run 1](https://github.com/vivekvj18/container-sbom-practical-guide/actions/runs/49473126161) (successful ArangoDB Syft, ArangoDB Trivy and Spark Syft jobs; the overall run failed) and [run 2](https://github.com/vivekvj18/container-sbom-practical-guide/actions/runs/49475343444) (successful ArangoDB cdxgen, Spark Trivy and Spark cdxgen jobs after validator and storage-preflight fixes). Temporary archive and extraction paths are retained as emitted by the scanners. The published JSONs and provenance remain usable after workflow artifacts expire.

## Inspect the provided samples

```bash
sha256sum -c SHA256SUMS
bash commands/inspect-sboms.sh outputs/{arangodb,spark,eggdrop}/*.json | jq .
```

The inspection command counts recursively within document-level components. It prints rows matching the ArangoDB identity and executable selectors, Spark Maven coordinates and the focal Catalyst locator, and the composition array. The same queries are run by the workflow. Component counts describe records. Interpret file locators, module identity, installed distribution identity and composition scope together with independent evidence.

## Generate SBOMs

Use Linux/amd64, Bash, curl, GNU coreutils, jq, Docker with client/server API 1.48 or later, and util-linux. cdxgen runs in a network namespace as the invoking user via privileged `unshare`; the scanner itself runs unprivileged. The command requires permitted noninteractive `sudo` for that setup and uses no network after archive verification. Use an adequately sized work volume and local Docker store. [Environment and storage budgets](environment.md)

```bash
bash commands/install-tools.sh
bash commands/scan-arangodb.sh run-arangodb-cdxgen cdxgen
bash commands/scan-spark.sh run-spark-trivy trivy
bash commands/scan-spark.sh run-spark-cdxgen cdxgen
bash commands/inspect-sboms.sh run-arangodb-cdxgen/evidence/cdxgen.json \
  run-spark-trivy/evidence/trivy.json run-spark-cdxgen/evidence/cdxgen.json | jq .
```

Use a new output directory when selecting `syft`, `trivy`, `cdxgen` or `all`. Each command pulls by digest, verifies the platform and image config, and saves a Linux/amd64 Docker archive. A fresh Trivy Java index is downloaded from the pinned public OCI manifest only for Spark. The download uses an empty cache and records its database metadata and hash. The small evidence directory is distinct from the work directory holding image data and cache files.

## Verify on GitHub Actions

Under **Actions → OSFY clean-runner SBOM reproduction → Run workflow**, select **missing** to repeat the three cells retried in run 2. Select **all** to run the full six-cell ArangoDB/Spark comparison on fresh runners. Jobs use separate workspaces and caches. There is no automatic trigger on push. On the run page, download the corresponding `osfy-<image>-<scanner>` artifacts and keep their folders intact. Each successful artifact includes raw output, checksums, scanner version evidence, storage measurements, commands and logs, schema validation and the inspection output. Failed preflights preserve their available logs and do not count as collected cells.

```bash
python3 commands/collect-results.py artifacts collected
```

The collector writes graph-ready counts and evidence JSON and exits nonzero if any clean-runner cell is missing. Separate successful runs can be downloaded into the same artifact parent directory if their cell names are distinct. Use a fresh result directory for each collection. The collector processes downloaded artifacts; the six hosted JSONs shipped here are identical to the corresponding successful artifact outputs. Eggdrop local samples are not part of that collector.

## Redistribution

This repository contains scripts, generated SBOMs and derived example counts. Images, binaries, dependency bundles, database contents and scanner caches are retrieved directly from their providers and are outside the package. License values reported inside a BOM describe individual packages. Scanner source and distribution terms are available for [Syft](https://github.com/anchore/syft), [Trivy](https://github.com/aquasecurity/trivy) and [cdxgen](https://github.com/cdxgen/cdxgen). Docker Official Image source information is available for [ArangoDB](https://hub.docker.com/_/arangodb), [Spark](https://hub.docker.com/_/spark) and [Eggdrop](https://hub.docker.com/_/eggdrop). Package authors retain their rights. Repository-wide licensing of the guide and generated inventories remains a publisher decision.
