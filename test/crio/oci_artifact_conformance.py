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

"""Compare the cache downloader with a real CRI-O mount of the same digest."""

import hashlib
import json
import os
import subprocess
from contextlib import ExitStack
from difflib import unified_diff
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from kserve_storage import Storage


REGISTRY = "127.0.0.1:5100"
PROBE_IMAGE = "registry.k8s.io/e2e-test-images/busybox:1.29-4"
MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
TITLE = "org.opencontainers.image.title"
MODELPACK_PATH = "org.cncf.model.filepath"
LEGACY_MODELPACK_PATH = "org.cnai.model.filepath"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def fixture_registry():
    responses = {"/v2/": ("application/json", b"{}")}
    references = {}

    def blob(repository, media_type, data):
        descriptor = {
            "mediaType": media_type,
            "size": len(data),
            "digest": digest(data),
        }
        responses[f"/v2/{repository}/blobs/{descriptor['digest']}"] = (
            media_type,
            data,
        )
        return descriptor

    for name, config_type, artifact_type, weights_annotations in (
        (
            "artifact-type",
            "application/vnd.oci.image.config.v1+json",
            "application/x-mlmodel",
            {
                TITLE: "models/model.safetensors",
                MODELPACK_PATH: "models/ignored-current",
                LEGACY_MODELPACK_PATH: "models/ignored-legacy",
            },
        ),
        (
            "config-media-type",
            "application/vnd.cncf.model.config.v1+json",
            None,
            {
                # The older and newer CRI-O streams use different keys.
                MODELPACK_PATH: "models/model.safetensors",
                LEGACY_MODELPACK_PATH: "models/model.safetensors",
            },
        ),
    ):
        repository = f"conformance/{name}"

        manifest = {
            "schemaVersion": 2,
            "mediaType": MANIFEST_TYPE,
            "config": blob(repository, config_type, b"{}"),
            "layers": [
                {
                    **blob(repository, "application/octet-stream", data),
                    "annotations": annotations,
                }
                for annotations, data in (
                    (weights_annotations, b"fixture weights\x00\xff"),
                    ({TITLE: "models/tokenizer/config.json"}, b'{"fixture": true}'),
                    ({TITLE: "metadata.json"}, b'{"outside": true}'),
                    ({TITLE: "models-other/ignored.txt"}, b"outside models"),
                )
            ],
        }
        if artifact_type:
            manifest["artifactType"] = artifact_type
        data = json.dumps(manifest).encode()
        manifest_digest = digest(data)
        responses[f"/v2/{repository}/manifests/{manifest_digest}"] = (
            MANIFEST_TYPE,
            data,
        )
        references[name] = f"{REGISTRY}/{repository}@{manifest_digest}"

    class RegistryHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            # CRI-O probes HTTPS before falling back to the loopback HTTP registry.
            pass

        def respond(self):
            response = responses.get(self.path)
            if response is None:
                self.send_error(404)
                return
            media_type, data = response
            self.send_response(200)
            self.send_header("Content-Type", media_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Docker-Distribution-API-Version", "registry/2.0")
            self.send_header("Docker-Content-Digest", digest(data))
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(data)

        do_GET = respond
        do_HEAD = respond

    return ThreadingHTTPServer(("127.0.0.1", 5100), RegistryHandler), references


def cri(*args, check=True):
    endpoint = os.environ.get("CRI_ENDPOINT", "unix:///var/run/crio/crio.sock")
    sudo = ["sudo", "-n"] if os.geteuid() != 0 else []
    return subprocess.run(
        [
            *sudo,
            "crictl",
            "--runtime-endpoint",
            endpoint,
            "--image-endpoint",
            endpoint,
            *args,
        ],
        stdout=subprocess.PIPE,
        text=True,
        check=check,
        timeout=90,
    ).stdout.strip()


def compare_artifact(root, pod_id, sandbox, name, reference):
    cri("pull", reference)
    container = root / "container.json"
    container.write_text(
        json.dumps(
            {
                "metadata": {"name": name, "attempt": 1},
                "image": {"image": PROBE_IMAGE},
                "command": ["sleep", "300"],
                "mounts": [
                    {
                        "container_path": "/mnt/models",
                        "image": {"image": reference},
                        "image_sub_path": "models",
                        "readonly": True,
                    }
                ],
                "log_path": f"{name}.log",
                "linux": {},
            }
        )
    )
    container_id = cri("create", pod_id, str(container), str(sandbox))
    try:
        cri("start", container_id)
        mounted = sorted(
            cri(
                "exec",
                "--sync",
                container_id,
                "sh",
                "-ec",
                "cd /mnt/models; find . -type f -exec sha256sum '{}' ';'",
            ).splitlines()
        )

        cache = root / name
        Storage.download(f"oci://{reference}", str(cache))
        cached = sorted(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(cache)}"
            for path in cache.rglob("*")
            if path.is_file()
        )
        if mounted != cached:
            difference = "\n".join(
                unified_diff(
                    mounted,
                    cached,
                    fromfile="CRI-O mount",
                    tofile="KServe cache",
                    lineterm="",
                )
            )
            raise AssertionError(
                f"{name} ({reference}) has mismatched files:\n{difference}"
            )
        if len(mounted) != 2:
            raise AssertionError(
                f"{name} ({reference}) should expose two model files: {mounted}"
            )
        print(f"{name} ({reference}): matched {len(mounted)} files", flush=True)
    finally:
        cri("rm", "--force", container_id, check=False)


def main():
    print(cri("version"), flush=True)
    cri("pull", PROBE_IMAGE)
    os.environ["KSERVE_OCI_INSECURE_REGISTRY"] = "true"
    with TemporaryDirectory(prefix="kserve-crio-") as tmp, ExitStack() as cleanup:
        root = Path(tmp)
        registry, references = fixture_registry()
        cleanup.enter_context(registry)
        thread = Thread(target=registry.serve_forever, daemon=True)
        thread.start()
        cleanup.callback(thread.join)
        cleanup.callback(registry.shutdown)

        sandbox = root / "sandbox.json"
        sandbox.write_text(
            json.dumps(
                {
                    "metadata": {
                        "name": "oci-artifact-conformance",
                        "namespace": "kserve-test",
                        "uid": root.name,
                        "attempt": 1,
                    },
                    "log_directory": str(root),
                    "linux": {
                        "security_context": {"namespace_options": {"network": 2}}
                    },
                }
            )
        )
        pod_id = cri("runp", str(sandbox))
        cleanup.callback(cri, "rmp", "--force", pod_id, check=False)
        for name, reference in references.items():
            compare_artifact(root, pod_id, sandbox, name, reference)


if __name__ == "__main__":
    main()
