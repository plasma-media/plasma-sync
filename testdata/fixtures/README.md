# API v1 fixtures

Request/response JSON uses deterministic example identifiers. Replace serverId,
deviceId, token, staging and revisions with values returned by the running server.
The password and token here are public test values, never production credentials.
The conformance runner consumes these requests and expected problem codes.
Blocks are opaque binary bytes rather than JSON; packet IDs and Content-Digest
must be calculated over the exact serialized request bytes, including whitespace.

`docs/openapi.yaml` uses JSON syntax, a subset of YAML 1.2, so Go's standard
library can read the same specification for the router parity test.

Run `python3 scripts/conformance.py` from any directory. It builds the repository's
Dockerfile and runs a disposable container with a test password, or builds and
runs the production binary when the Docker daemon is unavailable. An available
Docker daemon with a failed build is a failure, not a reason to skip the image.
The runner removes the container (including anonymous volumes), its image and
temporary binary/data on exit. Requirements: Python 3, Go; Docker when available.
