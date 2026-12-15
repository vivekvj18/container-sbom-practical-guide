#!/usr/bin/env python3
"""Copy only reviewed evidence types into an artifact staging directory."""
import hashlib
import re
import shutil
import sys
from pathlib import Path

# Exclude transient archives, DBs, executables, caches, Git data and config directories.
ALLOWED = re.compile(
    r"(?:[a-z_]+\.(?:stdout|stderr)\.log|"
    r"(?:start|finish|commands|status|storage)\.tsv|"
    r"(?:syft|trivy)\.yaml|"
    r"(?:syft|trivy|cdxgen|run|schema-validation|trivy-java-manifest|"
    r"trivy-java-metadata|observations)\.json|"
    r"(?:archive|trivy-java|scan-files)\.sha256|archive\.bytes|install\.log|"
    r"environment\.txt|TOOL_SHA256SUMS)"
)
SENSITIVE = re.compile(
    rb"/(?:home|Users)/(?!runner/)[A-Za-z0-9_.-]+/(?:Desktop|Downloads|Documents|[.]cache|[.]codex)/|"
    rb"-----BEGIN (?:[A-Z0-9 ]{1,40} )?PRIVATE KEY-----|"
    rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[A-Z0-9]{16})\b|"
    rb"https?://[^\s/:\"@]{1,100}:[^\s@/\"\\]{1,200}@"
)


def main():
    source, destination = map(Path, sys.argv[1:])
    files = sorted(
        file for file in source.glob("*")
        if file.is_file() and not file.is_symlink() and ALLOWED.fullmatch(file.name)
    )
    failed = any(file.stat().st_size > 48 * 2**20 or SENSITIVE.search(file.read_bytes()) for file in files)
    destination.mkdir()
    if failed:
        # Keep an uploadable diagnostic without copying the possible sensitive payload.
        (destination / "ARTIFACT_WITHHELD.txt").write_text(
            "A prepared file failed the size or public-content check. Review the run privately.\n"
        )
        raise SystemExit(1)
    manifest = []
    for file in files:
        checksum = hashlib.sha256(file.read_bytes()).hexdigest()
        shutil.copyfile(file, destination / file.name)
        manifest.append(f"{checksum}  {file.name}\n")
    if not manifest:
        raise SystemExit("No allowed evidence files")
    (destination / "SHA256SUMS").write_text("".join(manifest))


if __name__ == "__main__":
    main()
