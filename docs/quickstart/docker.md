# Run with Docker

The image is published to the GitHub Container Registry for `linux/amd64` and `linux/arm64`, with an SBOM
and build provenance attached.

```bash
docker run --rm ghcr.io/morpheuslord/gva --version
docker run --rm ghcr.io/morpheuslord/gva tools
```

| Tag | Meaning |
|---|---|
| `2.0.0`, `2.0`, `2` | A release and its moving minor and major tags |
| `latest` | The newest final release |
| `edge` | The newest pre-release (`2.0.0aN`) |

## What is inside

- GVA with every extra installed, entrypoint `gva`
- `nmap`
- `testssl.sh` (a separate GPL-2.0 program, run as its own process)
- The built web UI
- `THIRD_PARTY_NOTICES` in `/usr/share/doc/gva/`
- A non-root user (`gva`, uid 10001); working directory `/work`; data directory `/data`

## Everyday use

Mount your scope, workflows and a place for state and reports, and pass keys through the environment:

```bash
docker run --rm \
  -v "$PWD:/work" \
  -v gva-data:/data \
  -e ANTHROPIC_API_KEY \
  ghcr.io/morpheuslord/gva run .gva/external-surface.yaml --scope .gva/scope.yaml --fail-on high
```

`/data` holds the intel snapshots and, by default, the findings database (`GVA_DATA_DIR=/data`,
`GVA_STATE_PATH=/data/state.db`). Use a named volume, or the diff against the last run will start over on every container.

Update the intel store once per volume (or on a schedule):

```bash
docker run --rm -v gva-data:/data ghcr.io/morpheuslord/gva intel update
```

## Serve the API and web UI

```bash
docker run --rm -p 8000:8000 \
  -e GVA_API_TOKEN="$(openssl rand -hex 32)" \
  -v gva-data:/data \
  ghcr.io/morpheuslord/gva serve --host 0.0.0.0
```

Inside a container the server has to bind a non-loopback address, and GVA refuses to do that without
`GVA_API_TOKEN`. Every endpoint except `GET /health` then needs `Authorization: Bearer <token>`.

## Root-only nmap profiles

The container runs as an unprivileged user, which is enough for nmap profiles 1 to 4 (TCP connect scans).
Profiles 5 to 10 (SYN scans, OS detection, NSE `vuln` scripts) need raw sockets, which the container does not
have by default. Opt in for that one run, with only the capabilities nmap needs:

```bash
docker run --rm --user root --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$PWD:/work" ghcr.io/morpheuslord/gva \
  scan nmap --target 10.0.0.5 --scope scope.yaml --allow-intrusive
```

These profiles are `intrusive`. They also need `allow_intrusive: true` in the scope file. See
[scope and safety tiers](../concepts/scope-and-safety.md).

On Linux the host network is often what you want when scanning your own LAN: add `--network host`.

## Build it yourself

```bash
docker build -t gva .
docker build --build-arg GVA_VERSION=2.2.0.dev0 -t gva .
```

The build compiles the web UI (when `web/` exists), builds the wheel, and installs it into a slim runtime.
There is no `.git` folder in the build context, so the package version comes from the `GVA_VERSION` build argument.

testssl.sh is downloaded at a pinned release (`TESTSSL_VERSION`) and checked against a pinned SHA-256
(`TESTSSL_SHA256`). The build stops if the checksum is empty or does not match. If you override the version,
pass its checksum too:

```bash
curl -fsSL https://github.com/testssl/testssl.sh/archive/refs/tags/v3.2.5.tar.gz | sha256sum
docker build --build-arg TESTSSL_VERSION=3.2.5 --build-arg TESTSSL_SHA256=<that checksum> -t gva .
```
