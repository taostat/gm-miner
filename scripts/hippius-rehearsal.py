"""Rehearse the synthetic pilot with fixtures or two isolated local Envoy boots."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path


def local_docker(root):
    endpoint = subprocess.check_output(
        ["docker", "context", "inspect", "--format", '{{(index .Endpoints "docker").Host}}'],
        text=True,
    ).strip()
    if not endpoint.startswith("unix:///"):
        raise RuntimeError("The rehearsal requires a local Docker socket")

    # Pin the local socket and keep host registry and proxy credentials out of the lab.
    return {"HOME": str(root), "PATH": os.environ["PATH"], "DOCKER_HOST": endpoint}


def cached_images(env):
    miner, lab = json.loads(subprocess.check_output([
        "docker", "image", "inspect", "gm-miner-hippius:local", "gm-miner-hippius-lab:local",
    ], env=env))
    descriptor = miner.get("Descriptor") or {}
    if (
        descriptor.get("mediaType") not in (
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        )
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", descriptor.get("digest", ""))
        or not all(re.fullmatch(r"sha256:[0-9a-f]{64}", image["Id"]) for image in (miner, lab))
    ):
        raise RuntimeError("Need a single-platform miner manifest digest and two local image IDs")
    return descriptor["digest"], miner["Id"], lab["Id"]


def rehearse(root, lab=None):
    binary = Path(__file__).resolve().parents[1] / "target/debug/gmcli"
    journal = root / "rehearsal-testnet-demo.json"
    snapshot = root / "snapshot.json"
    vm_id = "vm-1"
    command = ["worker", "rehearse", "demo", "--account", "lab", "--project", "pilot"]

    def run(*args):
        subprocess.run(
            [binary, *args],
            cwd=root,
            env={"GMCLI_CONFIG_DIR": str(root), "HOME": str(root), "PATH": str(root)},
            check=True,
        )

    def checkpoint():
        return json.loads(journal.read_text())

    def observe(event=None, *, cleanup=False):
        saved = checkpoint()
        app = saved["intent"]
        del app["network"]
        app["vm_id"] = vm_id
        reply = dict(
            account="lab", project="pilot", complete=True, event=event,
            challenge=saved["challenge"], observed_at=int(time.time()), apps=[],
        )
        if event is None or event["kind"] not in ("vm_status", "release"):
            reply["apps"] = [app]
            reply["detail"] = dict(
                vm_id=vm_id, name=app["name"], compose_sha256=app["compose_sha256"],
                compose=(root / "hippius-compose.yaml").read_text(), public_ip="1.1.1.1",
            )
        if event and event["kind"] in ("runtime", "provision", "stream"):
            reply["allocation"] = dict(
                vm=dict(vm_id=vm_id, status="running", public_ip="1.1.1.1"),
                ip=dict(public_ip=dict(
                    address="1.1.1.1", state="applied", applied_at="2026-01-01T10:00:00Z",
                    network_ready=False, guest_inbound=dict(state="pending"),
                )),
            )
        snapshot.write_text(json.dumps(reply))
        flags = ["--check-cleanup", vm_id] if cleanup else []
        run(*command, "--snapshot", snapshot, *flags)

    if lab:
        env = local_docker(root)
        manifest, miner_id, lab_id = cached_images(env)
    else:
        manifest = "sha256:" + "a" * 64
    image = "ghcr.io/taostat/gm-miner@" + manifest
    run(
        "--network", "testnet", "deploy", "--cloud", "hippius",
        "--app-name", "demo", "--prepare-only", "--dist-dir", root,
        "--image-ref", image,
        "--secret-name", "OPENAI_API_KEY",
    )
    original = (root / "config.json").read_bytes()
    run(*command)
    run(*command)
    observe()
    digest = checkpoint()["intent"]["compose_sha256"]

    compose = (root / "hippius-compose.yaml").read_bytes()
    if (
        hashlib.sha256(compose).hexdigest() != digest
        or f'    image: "{image}"'.encode() not in compose.splitlines()
    ):
        raise RuntimeError("The exported Compose does not match the pinned plan")

    peers = []
    for boot in (1, 2):
        if boot == 2:
            observe(dict(kind="reboot_timeout", vm_id=vm_id))
            run(*command)
            observe(dict(kind="runtime", evidence_state="running"))
            if checkpoint()["state"]["stage"]["step"] != "reboot_uncertain":
                raise RuntimeError("Running alone cannot confirm a reboot")
        observe(dict(kind="runtime", evidence_state="awaiting-secrets"))
        token_id = checkpoint()["challenge"]
        if lab:
            result = subprocess.check_output([
                Path(__file__).with_name("hippius-local.sh"), "--cached", miner_id, lab_id, lab,
            ], env=env)
            response = json.loads(result)
            spki = response.get("peer_spki_sha256")
            if not spki:
                raise RuntimeError("Use the matching h2_lab.py with TLS peer key reporting")
            peers.append(spki)
        else:
            spki = str(boot) * 64
            response = dict(
                peer_spki_sha256=spki, status=200, chunks=3, stream_span_ms=1000, done=True,
            )
        verdict = dict(
            vm_id=vm_id, compose_sha256=digest, manifest_sha256="b" * 64,
            manifest_trust="pinned", nonce_source="fresh", nonce_hex=token_id,
            spki_source="handshake", spki_sha256=spki, spki_bound=True,
            channel_bound=True, state="awaiting-secrets", foreign=0,
        )
        push = dict(
            vm_id=vm_id, compose_sha256=digest, spki_sha256=spki,
            status="running", secrets_pushed=2, token_id=token_id, local_h2=bool(lab),
        )
        observe(dict(kind="provision", verdict=verdict, push=push))
        verdict.update(nonce_hex=checkpoint()["challenge"], state="running")
        response["token_id"] = token_id
        observe(dict(kind="stream", verdict=verdict, response=response))

    if checkpoint()["state"]["stage"]["step"] != "recovered_stream":
        raise RuntimeError("Missing recovery evidence")
    observe(cleanup=True)
    for status in ("decommissioning", "decommissioned"):
        observe(dict(kind="vm_status", vm_id=vm_id, status=status, public_ip="1.1.1.1"))
    vm = dict(vm_id=vm_id, status="decommissioned", public_ip=None)
    for lease in (dict(address="1.1.1.1", state="releasing"), None):
        observe(dict(kind="release", vm=vm, ip=dict(public_ip=lease)))
    if checkpoint()["state"]["stage"]["step"] != "released":
        raise RuntimeError("The simulation did not reach independent IPv4 release")
    if original != (root / "config.json").read_bytes():
        raise RuntimeError("Rehearsal modified the worker config")

    if lab:
        print(json.dumps(dict(
            mode="local_h2", miner_manifest=manifest, compose_sha256=digest, lab_id=lab_id,
            peer_spki_sha256=peers, cloud_lifecycle="simulated",
        )))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--local-h2", type=Path, metavar="LAB",
        help="Run cached images with the gm/scripts/hippius fixtures",
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        rehearse(Path(directory), args.local_h2)
