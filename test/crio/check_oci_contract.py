# Copyright 2026 The KServe Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Check KServe's OCI artifact constants against the source CRI-O compiles."""

import ast
import json
import re
import sys
from pathlib import Path
from urllib.request import urlopen


CRIO = "https://raw.githubusercontent.com/cri-o/cri-o"
STABLE = "3b8ff4e8ed196000a8f4ad4cad1fe4bd162cdb77"  # v1.33.6
STORAGE_SOURCE = (
    Path(__file__).resolve().parents[2]
    / "python/storage/kserve_storage/kserve_storage.py"
)
DOCKER_MANIFEST_TYPES = {
    "manifest.DockerV2Schema2MediaType",
    "manifest.DockerV2Schema1SignedMediaType",
}


def capture(pattern, source, field):
    match = re.search(pattern, source, re.MULTILINE)
    if not match:
        raise ValueError(f"Could not read {field}; review the upstream declaration")
    return match[1]


def rows(source, declaration):
    block = capture(
        rf"^[ \t]*{declaration}\s*\{{\n([\s\S]*?)^[ \t]*\}}[ \t]*$",
        source,
        declaration,
    )
    return [
        entry.strip().removesuffix(",")
        for line in block.splitlines()
        if (entry := line.split("//", 1)[0]).strip()
    ]


def literal(source, name):
    return json.loads(capture(rf'^\s*{name}\s*=\s*("(?:[^"\\]|\\.)*")', source, name))


def digest_lengths(source):
    hashes = dict(
        (symbol.strip(), implementation.strip())
        for symbol, implementation in (
            entry.split(":", 1)
            for entry in rows(source, r"algorithms\s*=\s*map\[Algorithm\]crypto\.Hash")
        )
    )
    hex_lengths = {}
    for entry in rows(
        source, r"anchoredEncodedRegexps\s*=\s*map\[Algorithm\]\*regexp\.Regexp"
    ):
        match = re.fullmatch(
            r"([A-Z0-9_]+):\s*regexp\.MustCompile\(`\^\[a-f0-9\]\{(\d+)}\$`\)",
            entry,
        )
        if not match:
            raise ValueError(f"Review the upstream digest encoding rule {entry!r}")
        symbol, length = match.groups()
        if hashes.pop(symbol, None) != f"crypto.{symbol}":
            raise ValueError(f"Review the upstream hash implementation for {symbol}")
        hex_lengths[literal(source, rf"{symbol}\s+Algorithm")] = int(length)
    if hashes:
        raise ValueError(f"Digest algorithms without checked encoding rules: {hashes}")
    return hex_lengths


def upstream_contract(read, modelpack_constant, expected_docker_manifests):
    store = read("internal/ociartifact/store.go")
    image_spec = capture(r'^\s*specs "([^"]+)"', store, "OCI image spec import")
    model_spec = capture(r'^\s*modelSpec "([^"]+)"', store, "ModelPack import")
    image_module = capture(r'^\s*"([^"]+/image/v5)/manifest"', store, "image import")
    digest_module = capture(r'^\s*"([^"]+/go-digest)"', store, "digest import")

    media_types = read(f"vendor/{image_spec}/mediatype.go")
    container_manifest = read(f"vendor/{image_module}/manifest/manifest.go")
    internal_manifest = read(f"vendor/{image_module}/internal/manifest/manifest.go")

    def config_media_type(value):
        if value.startswith('"'):
            return json.loads(value)
        if value.startswith("specs."):
            return literal(media_types, value.removeprefix("specs."))
        if value.startswith("manifest."):
            symbol = value.removeprefix("manifest.")
            if re.search(
                rf"^\s*{symbol}\s*=\s*manifest\.{symbol}\s*$",
                container_manifest,
                re.MULTILINE,
            ):
                return literal(internal_manifest, symbol)
            return literal(container_manifest, symbol)
        raise ValueError(f"Unrecognized config media type declaration: {value}")

    annotations = capture(
        r"^func artifactName\([^\n]+\{\n([\s\S]*?)^}",
        store,
        "artifactName",
    )
    annotation_tokens = " ".join(annotations.split())
    expected_lookups = " ".join(
        f"if name, ok := annotations[{selector}]; ok {{ return name }}"
        for selector in ("specs.AnnotationTitle", "modelSpec.AnnotationFilepath")
    )
    if annotation_tokens != expected_lookups + ' return ""':
        raise ValueError(f"Artifact filename lookup changed: {annotation_tokens}")

    expected_manifests = {"specs.MediaTypeImageManifest"} | expected_docker_manifests
    observed_manifests = set(rows(store, r"(?:var )?imageMimeTypes\s*:?=\s*\[\]string"))
    if observed_manifests != expected_manifests:
        raise ValueError(
            f"Image manifest types added: {sorted(observed_manifests - expected_manifests)}. "
            f"Removed: {sorted(expected_manifests - observed_manifests)}."
        )
    return {
        "_OCI_MANIFEST_MEDIA_TYPE": literal(media_types, "MediaTypeImageManifest"),
        "_OCI_IMAGE_CONFIG_MEDIA_TYPES": {
            config_media_type(entry)
            for entry in rows(store, r"(?:var )?configMediaTypes\s*:?=\s*\[\]string")
        },
        "_OCI_LAYER_TITLE": literal(
            read(f"vendor/{image_spec}/annotations.go"), "AnnotationTitle"
        ),
        modelpack_constant: literal(
            read(f"vendor/{model_spec}/annotations.go"), "AnnotationFilepath"
        ),
        "_OCI_DIGEST_HEX_LENGTHS": digest_lengths(
            read(f"vendor/{digest_module}/algorithm.go")
        ),
    }


def download(url):
    with urlopen(url, timeout=20) as response:
        return response.read().decode()


def main():
    assignments = {
        node.targets[0].id: node.value
        for node in ast.parse(STORAGE_SOURCE.read_text()).body
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
    }
    main_sha = json.loads(
        download("https://api.github.com/repos/cri-o/cri-o/commits/main")
    )["sha"]
    failures = []
    for revision, modelpack_constant, docker_manifest_types in (
        (STABLE, "_OCI_LEGACY_MODELPACK_LAYER_PATH", DOCKER_MANIFEST_TYPES),
        (
            main_sha,
            "_OCI_MODELPACK_LAYER_PATH",
            DOCKER_MANIFEST_TYPES | {"manifest.DockerV2Schema1MediaType"},
        ),
    ):
        print(f"Checking CRI-O {revision}", flush=True)
        try:
            upstream = upstream_contract(
                lambda path, revision=revision: download(f"{CRIO}/{revision}/{path}"),
                modelpack_constant,
                docker_manifest_types,
            )
            for name, expected in upstream.items():
                actual = ast.literal_eval(assignments[name])
                if actual != expected:
                    failures.append(
                        f"{revision} {name}: KServe {actual!r}, CRI-O {expected!r}"
                    )
        except (KeyError, OSError, ValueError) as error:
            failures.append(f"{revision}: {error}")

    if failures:
        sys.exit("Review OCI artifact compatibility:\n" + "\n".join(failures))


if __name__ == "__main__":
    main()
