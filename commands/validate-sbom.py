#!/usr/bin/env python3
"""Validate against the official CycloneDX 1.7 schema and pinned dependencies."""
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

REVISION = "5fee6af48d43c751dc6a5b31138f06af2b10bac5"
BASE = f"https://raw.githubusercontent.com/CycloneDX/specification/{REVISION}/schema"
FILES = {
    "bom-1.7.schema.json": "73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce",
    "cryptography-defs.schema.json": "77ab2f4779ed626e03399ebd3c4cf1189e6651a5430af56979ef637beadad09d",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
}


def make_validator(store):
    # Resolve each reference in its own schema resource, including after oneOf.
    # Registry has no automatic remote retrieval; only checksum-pinned resources
    # supplied by main() are available.
    registry = Registry().with_resources(
        (uri, Resource.from_contents(schema, default_specification=DRAFT7))
        for uri, schema in store.items()
    )
    return Draft7Validator(
        store["http://cyclonedx.org/schema/bom-1.7.schema.json"],
        registry=registry,
        format_checker=Draft7Validator.FORMAT_CHECKER,
    )


def main():
    bom, cache = map(Path, sys.argv[1:])
    cache.mkdir(parents=True, exist_ok=True)
    store = {}
    for filename, digest in FILES.items():
        path = cache / filename
        if path.is_file():
            payload = path.read_bytes()
        else:
            with urllib.request.urlopen(f"{BASE}/{filename}", timeout=60) as response:
                payload = response.read(2**20 + 1)
        if len(payload) > 2**20 or hashlib.sha256(payload).hexdigest() != digest:
            raise ValueError(f"Unexpected schema bytes: {filename}")
        path.write_bytes(payload)
        for protocol in ("http", "https"):
            store[f"{protocol}://cyclonedx.org/schema/{filename}"] = json.loads(payload)
    document = json.loads(bom.read_bytes())
    if (document.get("bomFormat"), document.get("specVersion")) != ("CycloneDX", "1.7"):
        raise ValueError("Expected CycloneDX 1.7")
    validator = make_validator(store)
    error = next(validator.iter_errors(document), None)
    result = {"valid": error is None, "schema_revision": REVISION, "schema_sha256": FILES}
    if error is not None:
        result["error_path"] = error.json_path
        result["failed_keyword"] = error.validator
    print(json.dumps(result, indent=2))
    return int(error is not None)


if __name__ == "__main__":
    sys.exit(main())
