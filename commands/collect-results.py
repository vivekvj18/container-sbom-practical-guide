#!/usr/bin/env python3
"""Collect verified download artifacts without filling gaps from prior results."""
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

CELLS = [
    (image, tool)
    for image in ("arangodb", "spark")
    for tool in ("syft", "trivy", "cdxgen")
]
VERSIONS = {"syft": "1.57.2", "trivy": "0.77.0", "cdxgen": "13.9.0"}


def read_json(path):
    return json.loads(path.read_bytes())


def verify(folder):
    manifest = folder / "SHA256SUMS"
    hashes = {}
    for line in manifest.read_text().splitlines():
        digest, name = line.split("  ", 1)
        if not re.fullmatch(r"[a-f0-9]{64}", digest) or not re.fullmatch(r"[\w.-]+", name) or name in hashes:
            raise ValueError(f"Invalid checksum entry in {folder}: {name}")
        path = folder / name
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Checksum failed for {path}")
        hashes[name] = digest
    actual = {file.name for file in folder.iterdir() if file.name != manifest.name}
    if actual != hashes.keys():
        raise ValueError(f"{folder} contains files outside its checksum manifest")
    return hashes


def write_csv(path, fields, rows):
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fields)
        writer.writeheader()
        writer.writerows(rows)


def main():
    downloads, output = map(Path, sys.argv[1:])
    if not downloads.is_dir():
        raise SystemExit("Download directory does not exist")
    output.mkdir()
    count_fields = (
        "image tool version start_utc status total file non_file compositions sha256 run_url"
    ).split()
    counts, types, observations = [], [], {}
    for image, tool in CELLS:
        cell = f"{image}-{tool}"
        folder = downloads / f"osfy-{cell}"
        row = {"image": image, "tool": tool, "version": VERSIONS[tool], "status": "MISSING"}
        counts.append(row)
        if not folder.exists():
            continue
        if (folder / "ARTIFACT_WITHHELD.txt").is_file():
            row["status"] = "ARTIFACT_WITHHELD"
            continue
        hashes = verify(folder)
        row["status"] = "INCOMPLETE"
        required = {"start.tsv", "finish.tsv", "TOOL_SHA256SUMS", "run.json", "observations.json",
                    "schema-validation.json", "archive.sha256", f"{tool}.json"}
        if not required.issubset(hashes):
            continue
        run = read_json(folder / "run.json")
        date, observed_image, observed_tool, _ = (folder / "start.tsv").read_text().strip().split("\t")
        if ((run["case"], run["tool"]) != (image, tool) or (observed_image, observed_tool) != (image, tool)
                or (folder / "finish.tsv").read_text().strip().split("\t")[-1] != "0"
                or read_json(folder / "schema-validation.json")["valid"] is not True):
            raise ValueError(f"Unexpected run attestation for {cell}")
        snapshot = read_json(folder / "observations.json")
        if snapshot["file"] != f"{tool}.json":
            raise ValueError(f"Unexpected inspection filename for {cell}")
        row.update(
            status="COMPLETE", start_utc=date, total=snapshot["total"], file=snapshot["file_entries"],
            non_file=snapshot["non_file_entries"], compositions=len(snapshot["compositions"]),
            sha256=hashes[f"{tool}.json"], run_url=run["run_url"],
        )
        types.extend({"image": image, "tool": tool, **item} for item in snapshot["by_type"])
        observations[cell] = {
            key: snapshot[key] for key in (
                "arangodb", "spark_modules", "spark_named_records", "spark_catalyst_4_3_0", "compositions"
            )
        }
    write_csv(output / "component-counts.csv", count_fields, counts)
    write_csv(output / "component-types.csv", ["image", "tool", "type", "count"], types)
    (output / "observations.json").write_text(json.dumps(observations, indent=2) + "\n")
    complete = sum(row["status"] == "COMPLETE" for row in counts)
    print(f"{complete}/6 clean-runner scan artifacts verified.")
    return int(complete != 6)


if __name__ == "__main__":
    sys.exit(main())
