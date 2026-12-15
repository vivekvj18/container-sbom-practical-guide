# Execution environment and storage

The workflow targets a fresh GitHub-hosted Ubuntu 24.04 x64 virtual machine for each scanner and image. Standard hosted runner specifications list 14 GB SSD and different RAM allowances for public and private repositories. A job's measured free bytes determine whether it can proceed. Docker platform-specific save requires client and server API 1.48 or later. The workflow records runner image version, Docker version and storage driver for each job. [GitHub runner documentation](https://docs.github.com/en/actions/how-tos/write-workflows/choose-where-workflows-run/choose-the-runner-for-a-job), [Docker save documentation](https://docs.docker.com/reference/cli/docker/image/save/)

## Minimum preflight free space after tool installation

| Cell | Workspace if separate, bytes | Workspace and Docker on same filesystem, bytes |
|---|---:|---:|
| ArangoDB Syft or Trivy | 4,047,764,480 | 5,813,827,584 |
| **ArangoDB cdxgen** | **5,066,719,232** | **6,832,782,336** |
| Spark Syft | 5,511,299,072 | 8,740,896,768 |
| **Spark Trivy** | **8,809,229,724** | **12,038,827,420** |
| **Spark cdxgen** | **6,592,397,312** | **9,821,995,008** |

These are conservative admission budgets, not measured scanner peak usage. The original pinned images' retained uncompressed layer totals were 614,596,096 bytes for ArangoDB and 1,346,363,392 bytes for Spark. The budgets include Docker staging and unpacking, saved archive, scanner work and a 2 GiB operating reserve. Any separate Docker or containerd storage filesystem is measured independently and needs 3,913,546,752 free bytes for ArangoDB or 5,377,081,344 for Spark. The scripts log both free bytes and available inodes and recheck before archive save, before scan operations and afterwards. They bound the saved archive size and the individual Java database download/extraction files. These checks do not impose a filesystem quota on Docker or the scanners.

If a cell cannot fit, the preflight log reports required and available bytes. A clean Ubuntu 24.04 x64 VM with 16 GiB RAM, Docker API 1.48 or later and at least 20 GiB free after software installation is a practical fallback. Check the Docker and workspace mounts independently if they are separate. No Docker pruning is part of the workflow. For the Spark Trivy cell only, the hosted runner discards the verified installer archives and unused Syft and cdxgen binaries after recording their checksums and versions. Before/after free space is logged; all admission budgets are unchanged.

## Tool and data isolation

- Syft 1.57.2, Trivy 0.77.0 and cdxgen 13.9.0 are installed from official Linux/amd64 release artifacts. Installer and executable SHA-256 values are checked against the pinned values before acquisition.
- Every cell uses new scanner configuration, cache and temporary directories. ArangoDB Trivy runs in inventory-only mode without vulnerability or Java database refreshes. Spark Trivy downloads the pinned 15 December 2026 Java index into a new empty cache. The manifest declares one compressed layer of 1,016,229,276 bytes. The database contents are excluded from uploaded artifacts; the downloaded bytes are represented by metadata and SHA-256.
- cdxgen uses the standalone release, its bundled Node 26.12.1, and an offline network namespace. Package and license lookup settings are explicit.
- Clean-run artifacts are checksum-bound separately from the existing sample data. CycloneDX 1.7 validation uses an upstream pinned schema and dependencies. The workflow publishes log and result allowlists with a 7-day retention period. Archive files, database files, binaries, workload caches and Git files are outside that allowlist.
