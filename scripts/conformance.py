#!/usr/bin/env python3
"""Build and exercise the production container (binary fallback if Docker unavailable).

Requires Python 3 and either Docker or Go on PATH. Uses disposable data and
always stops the process/container.
Run from any directory: python3 scripts/conformance.py.
"""
import base64
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "testdata/fixtures"
SPEC = json.loads((ROOT / "docs/openapi.yaml").read_text())


def validate(value, schema):
    """Validate the JSON Schema keywords used by this contract (not a general validator)."""
    if "$ref" in schema:
        return validate(value, SPEC["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]])
    if "anyOf" in schema:
        for choice in schema["anyOf"]:
            try:
                validate(value, choice)
                return
            except AssertionError:
                pass
        raise AssertionError(("no matching schema", value))
    kinds = {"null": value is None, "object": isinstance(value, dict),
             "array": isinstance(value, list), "string": isinstance(value, str),
             "integer": isinstance(value, int) and not isinstance(value, bool),
             "boolean": isinstance(value, bool)}
    types = schema.get("type", list(kinds))
    if isinstance(types, str):
        types = [types]
    assert any(kinds[kind] for kind in types), ("type", value, schema)
    if "const" in schema:
        assert value == schema["const"]
    if "minimum" in schema:
        assert value >= schema["minimum"]
    if "pattern" in schema:
        assert re.search(schema["pattern"], value)
    if isinstance(value, dict):
        assert all(key in value for key in schema.get("required", [])), ("required", value, schema)
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            assert not value.keys() - props.keys()
        for key in value.keys() & props.keys():
            validate(value[key], props[key])
    if isinstance(value, list) and "items" in schema:
        for item in value:
            validate(item, schema["items"])


def operation(method, path):
    path = path.split("?", 1)[0]
    for template, item in SPEC["paths"].items():
        if re.fullmatch(re.sub(r"\{[^}]+\}", "[^/]+", template), path):
            return item[method.lower()]
    raise AssertionError(("undocumented route", method, path))


def fixture(name):
    return json.loads((FIXTURES / (name + ".json")).read_text())


def run(binary_only=False):
    examples = {"login.request": "LoginRequest", "login.response": "Login",
                "staging.request": "StagingRequest", "staging.response": "Staging",
                "commit.request": "Commit", "dataset.response": "Dataset",
                "packet.request": "Packet", "changes.response": "Changes",
                "revoked.response": "Problem", "conflict.response": "Problem"}
    for name, schema in examples.items():
        validate(fixture(name), SPEC["components"]["schemas"][schema])
    docker = shutil.which("docker")
    use_docker = not binary_only and docker and subprocess.run(
        [docker, "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ).returncode == 0
    container = None
    process = None
    image = "plasma-sync-s6:" + str(os.getpid())
    with tempfile.TemporaryDirectory(prefix="plasma-s6-") as work:
        try:
            if use_docker:
                subprocess.run([docker, "build", "-t", image, "."], cwd=ROOT, check=True)
                container = subprocess.check_output([
                    docker, "run", "-d", "-p", "127.0.0.1::8080",
                    "-e", "PLASMA_SYNC_PASSWORD=",
                    "-e", "PLASMA_SYNC_MDNS=false", image
                ], text=True).strip()
                port = subprocess.check_output([docker, "port", container, "8080/tcp"], text=True).strip().rsplit(":", 1)[1]
                print("Conformance target: production Docker container", flush=True)
            else:
                go = shutil.which("go")
                if not go:
                    raise SystemExit("Go was not found in PATH. Add Go to PATH to run binary conformance.")
                binary = str(Path(work) / "plasma-sync")
                subprocess.run([go, "build", "-o", binary, "./cmd/plasma-sync"], cwd=ROOT, check=True)
                with socket.socket() as sock:
                    sock.bind(("127.0.0.1", 0))
                    port = str(sock.getsockname()[1])
                env = dict(os.environ, PLASMA_SYNC_PASSWORD="", PLASMA_SYNC_DATA_DIR=work,
                           PLASMA_SYNC_ADDR="127.0.0.1:" + port, PLASMA_SYNC_MDNS="false")
                process = subprocess.Popen([binary], env=env, stdout=subprocess.DEVNULL)
                print("Conformance target: production binary (explicit --binary or Docker unavailable)", flush=True)
            url = "http://127.0.0.1:" + port
            exercised = set()

            def request(method, path, expected, body=None, token=None, headers=None):
                contract = operation(method, path)
                h = {"Plasma-Sync-Protocol": "1", **(headers or {})}
                if token:
                    # Respect the advertised production limit of 10 requests/s.
                    time.sleep(.15)
                    h["Authorization"] = "Bearer " + token
                if body is not None and not isinstance(body, bytes):
                    validate(body, contract["requestBody"]["content"]["application/json"]["schema"])
                    body = json.dumps(body).encode()
                    h["Content-Type"] = "application/json"
                req = urllib.request.Request(url + path, body, h, method=method)
                try:
                    res = urllib.request.urlopen(req, timeout=10)
                except urllib.error.HTTPError as error:
                    res = error
                with res:
                    raw = res.read()
                    expected_statuses = expected if isinstance(expected, tuple) else (expected,)
                    assert res.status in expected_statuses, (method, path, res.status, raw)
                    status = str(res.status)
                    assert status in contract["responses"], (method, path, "undocumented response", status)
                    content = contract["responses"][status].get("content", {})
                    media = res.headers.get_content_type()
                    if content:
                        assert media in content, (method, path, "unexpected content type", media)
                    else:
                        assert not raw, (method, path, "unexpected response body", raw)
                    value = raw
                    if content and media.endswith("json"):
                        value = json.loads(raw)
                        validate(value, content[media]["schema"])
                    exercised.add(contract["operationId"])
                    return value

            for attempt in range(100):
                try:
                    request("GET", "/healthz", 200)
                    break
                except (OSError, AssertionError):
                    if attempt == 99:
                        raise
                    time.sleep(.1)
            request("HEAD", "/healthz", 200)
            info = request("GET", "/v1/info", 200)
            assert info["server"] == "plasma-sync" and 1 in info["protocols"]
            request("HEAD", "/v1/info", 200)

            credentials = fixture("login.request")
            setup = {"password": credentials["password"]}
            request("POST", "/v1/setup", 201, setup, headers={"Origin": url})
            assert request("POST", "/v1/setup", 409, setup, headers={"Origin": url})["code"] == "already_setup"
            # Setup and login share a one-second admission interval for this IP.
            time.sleep(1)
            login = request("POST", "/v1/login", 201, credentials)
            token = login["token"]
            assert login["serverId"] == info["serverId"]

            def auth(method, path, status, body=None, headers=None):
                return request(method, path, status, body, token, headers)

            devicepath = "/v1/devices/" + login["deviceId"]
            devices = auth("GET", "/v1/devices", 200)
            assert len(devices) == 1 and devices[0]["id"] == login["deviceId"]
            assert devices[0]["name"] == credentials["deviceName"] and devices[0]["current"]
            auth("HEAD", "/v1/devices", 200)
            auth("PATCH", devicepath, 204, {"name": "Renamed TV"})
            assert auth("GET", "/v1/devices", 200)[0]["name"] == "Renamed TV"
            assert auth("GET", "/v1/dataset", 200)["head"] is None
            auth("HEAD", "/v1/dataset", 200)

            def stage(generation, parent=None):
                body = fixture("staging.request")
                body.update(generation=generation, parent=parent)
                return auth("POST", "/v1/stagings", 201, body)["staging"]
            staging = stage("s6-generation")
            blockpath = "/v1/stagings/" + staging + "/blocks/0"
            auth("PUT", blockpath, 201, b"opaque snapshot")
            auth("PUT", blockpath, 200, b"opaque snapshot")
            assert auth("GET", blockpath, 200) == b"opaque snapshot"
            auth("HEAD", blockpath, 200)
            commit = fixture("commit.request")
            commit["staging"] = staging
            head = auth("POST", "/v1/dataset/head", 201, commit)
            assert head["head"]["generation"] == "s6-generation"
            assert auth("POST", "/v1/dataset/head", 200, commit) == head
            rival = stage("s6-rival")
            conflict = auth("POST", "/v1/dataset/head", 412,
                            dict(staging=rival, blockCount=0, expectedRevision=0))
            assert conflict["code"] == fixture("conflict.response")["code"]
            assert conflict["revision"] == head["revision"]
            packet = json.dumps(fixture("packet.request")).encode()
            digest = hashlib.sha256(packet).digest()
            packetpath = "/v1/generations/s6-generation/packets/" + digest.hex()
            headers = {"Content-Digest": "sha-256=:" + base64.b64encode(digest).decode() + ":"}
            with concurrent.futures.ThreadPoolExecutor() as pool:
                poll = pool.submit(auth, "GET", "/v1/dataset/changes?since=" + str(head["revision"]) + "&timeout=5", 200)
                time.sleep(.2)
                seq = auth("PUT", packetpath, 201, packet, headers)["seq"]
                assert poll.result()["revision"] == seq
            assert auth("PUT", packetpath, 200, packet, headers)["seq"] == seq
            page = auth("GET", "/v1/generations/s6-generation/packets", 200)
            assert page["items"][0]["id"] == digest.hex() and page["next"] is None
            auth("HEAD", "/v1/generations/s6-generation/packets", 200)
            auth("GET", "/v1/dataset/changes?since=" + str(seq), 204)
            auth("HEAD", "/v1/dataset/changes?since=" + str(seq), 204)
            # Two publishers inspect the same cut; exactly one CAS wins.
            left = stage("s6-next-a", "s6-generation")
            right = stage("s6-next-b", "s6-generation")

            def publish(staging_id):
                return auth("POST", "/v1/dataset/head", (201, 412),
                            dict(staging=staging_id, blockCount=0, expectedRevision=seq))

            with concurrent.futures.ThreadPoolExecutor() as pool:
                results = list(pool.map(publish, [left, right]))
            winners = [result for result in results if "head" in result and "code" not in result]
            assert len(winners) == 1
            seq = winners[0]["revision"]
            assert auth("GET", "/v1/generations/s6-generation/packets", 410)["code"] == "generation_gone"
            assert auth("PUT", packetpath, 409, packet, headers)["code"] == "bootstrap_required"

            confirm = urllib.parse.urlencode({"confirm": info["serverId"]})
            deleted = auth("DELETE", "/v1/dataset?" + confirm, 200)
            assert deleted["serverId"] == info["serverId"] and deleted["revision"] > seq
            dataset = auth("GET", "/v1/dataset", 200)
            assert dataset["head"] is None and dataset["revision"] == deleted["revision"]
            with concurrent.futures.ThreadPoolExecutor() as pool:
                poll = pool.submit(auth, "GET", "/v1/dataset/changes?since=" + str(deleted["revision"]) + "&timeout=5", 401)
                time.sleep(.2)
                auth("DELETE", devicepath, 204)
                assert poll.result()["code"] == "revoked"
            assert auth("GET", "/v1/dataset", 401)["code"] == fixture("revoked.response")["code"]
            documented = {op["operationId"] for item in SPEC["paths"].values() for op in item.values()}
            assert exercised == documented, ("unexercised operations", sorted(documented - exercised))
            print(f"PASS: {len(exercised)} OpenAPI operations across {len(SPEC['paths'])} paths")
        finally:
            if container:
                subprocess.run([docker, "stop", "-t", "5", container], check=True, stdout=subprocess.DEVNULL)
                subprocess.run([docker, "rm", "-v", container], check=True, stdout=subprocess.DEVNULL)
            if use_docker:
                subprocess.run([docker, "image", "rm", image], stdout=subprocess.DEVNULL, check=False)
            if process:
                process.terminate()
                try:
                    process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", action="store_true", help="exercise binary fallback explicitly")
    run(parser.parse_args().binary)
