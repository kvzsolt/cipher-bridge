<p align="center">
  <img src="docs/cipherbridge.svg" alt="CipherBridge" width="100%">
</p>

<p align="center">
  <a href="https://github.com/kvzsolt/cipher-bridge/actions/workflows/ci.yml?query=branch%3Adevelop"><img alt="CI for develop" src="https://img.shields.io/github/actions/workflow/status/kvzsolt/cipher-bridge/ci.yml?branch=develop&amp;label=CI&amp;logo=githubactions&amp;logoColor=white"></a>
  <a href="https://github.com/kvzsolt/cipher-bridge/releases/latest"><img alt="GitHub release" src="https://img.shields.io/github/v/release/kvzsolt/cipher-bridge?color=0e9488&amp;logo=github"></a>
  <a href="LICENSE"><img alt="AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-4758ab?logo=gnu&amp;logoColor=white"></a>
  <a href="pyproject.toml"><img alt="Requires Python 3.13 or newer" src="https://img.shields.io/badge/python-3.13%2B-3977ab?logo=python&amp;logoColor=white"></a>
  <a href="https://github.com/kvzsolt/cipher-bridge/pulls"><img alt="Open pull requests" src="https://img.shields.io/github/issues-pr/kvzsolt/cipher-bridge?label=open%20PRs&amp;logo=github&amp;color=7652bd"></a>
</p>

<p align="center"><strong>Two tiny captures. One rule. A verdict you can reproduce.</strong></p>
<p align="center">
  <a href="#run-the-pair">Quick start</a> ·
  <a href="#inside-the-lab">How it works</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="CONTRIBUTION.md">Contribute</a>
</p>

CipherBridge checks whether a real Suricata installation can tell two synthetic HTTP requests
apart. Generate both PCAPs locally, run the same rule against each and get a JSON result with a
shell-friendly exit code. No live interface, root privileges or Python runtime dependencies required.

| Fixture | Request | Expected result with the bundled rule |
| --- | --- | --- |
| Marker · 908 bytes | `GET /cipherbridge-test` | One alert with SID `4200001` |
| Control · 897 bytes | `GET /health` | No marker alert |

The control catches a rule that matches everything. The marker catches an engine that stays
silent. **Run both with the same configuration.** A passing pair verifies this one detection path.

## Run the pair

Start with a checkout of the release and [uv](https://docs.astral.sh/uv/). Generating the
fixtures takes only Python 3.13+. The two detection commands also need the `suricata`
executable on your path and a trusted lab configuration. For a container, skip to
[Run with Docker](#run-with-docker).

```sh
git clone --branch v0.1 --depth 1 https://github.com/kvzsolt/cipher-bridge.git
cd cipher-bridge
uv sync --locked --no-dev
lab="$(mktemp -d)"

uv run --locked --no-dev cipherbridge fixture --output "$lab/marker.pcap"
uv run --locked --no-dev cipherbridge fixture --negative --output "$lab/control.pcap"

uv run --locked --no-dev cipherbridge detect --pcap "$lab/marker.pcap" \
  --output "$lab/marker" --expect alert
uv run --locked --no-dev cipherbridge detect --pcap "$lab/control.pcap" \
  --output "$lab/control" --expect no-alert
```

Expect `test_marker_detected` to change from `true` to `false`. Both commands should exit
with `0`. The control with the bundled rule produces this result.

```json
{"test_marker_detected": false, "alerts": []}
```

Use a new workspace for each run. Existing PCAPs and log directories are protected against reuse.
Inspect `$lab/marker/eve.json` to see the engine's evidence.

### Run with Docker

From the checkout, build once and run the pair in a disposable container. The build downloads
packages. The test runs as an unprivileged user with networking disabled.

```sh
docker build -t cipherbridge:local .
docker run --rm --network none --cap-drop ALL --entrypoint /bin/sh cipherbridge:local -ec '
  cipherbridge fixture --output marker.pcap
  cipherbridge fixture --negative --output control.pcap
  cipherbridge detect --pcap marker.pcap --output marker --expect alert
  cipherbridge detect --pcap control.pcap --output control --expect no-alert
'
```

## Inside the lab

1. [The writer](src/cipherbridge/pcap.py) builds ten Ethernet frames with fixed addresses,
   timestamps, valid checksums and a complete TCP exchange. Every run yields the same PCAP bytes.
2. [The adapter](src/cipherbridge/suricata.py) invokes Suricata in offline mode with the
   [packaged rule](src/cipherbridge/fixture.rules) and a fresh output directory.
3. [The CLI](src/cipherbridge/cli.py) reads EVE JSON, reports alert metadata and compares
   **only SID `4200001`** with the expectation. Engine-generated flow IDs may vary.

| Exit | Meaning | What to check |
| --- | --- | --- |
| `0` | Verdict matches the expectation | Check that the other fixture passed too. |
| `1` | The engine ran and the marker verdict differs | Inspect the selected PCAP, rule and alert records. |
| `2` | Input, configuration, engine or evidence error | Read stderr, check file paths and use a fresh log directory. |

The default configuration is `/etc/suricata/suricata.yaml`. Set `SURICATA_CONFIG` or use
`--config PATH` to override it. Configure one regular, unthreaded `eve.json` with `alert`
and either `flow` or `http` events. A stats-only log cannot pass as a quiet control.
Use `--rules PATH` for a trusted alternative rules file declaring the same marker SID.
Suricata loads that file exclusively for this run.

**Scope of v0.1** · Offline synthetic verification. Live capture, TLS decryption, runtime
collection and traffic blocking are outside this release. Keep real traffic and secrets
out of fixtures and reports. See the [lab boundaries](SECURITY.md#lab-boundaries).

## Roadmap

| Version | Milestone | How we know it works |
| --- | --- | --- |
| **v0.1** | **Offline detection** | The installed wheel and real Suricata agree on both fixtures. |
| v0.2 | Versioned EVE and Tetragon events | Sanitized fixtures round-trip with source identity, redaction rules and missing fields preserved. |
| v0.3 | Evidence-based correlation | Replaying reordered events gives the same links. Ambiguous matches stay unresolved. |
| v0.4 | Developer output connectors | Correlated bursts collapse by fingerprint into deterministic Webhook, Discord, Linear and Sentry payloads. |
| v0.5 | Opt-in application metadata | An authorized lab can limit fields, enrich incidents, expire records and disconnect cleanly. |
| v0.6 | Bounded streaming | Burst tests account for losses and sink backpressure while reporting latency, throughput and memory use. |
| v0.7 | Incremental Rust port | Each ported module matches the Python reference on shared fixtures, links and sink payloads. |

Input scope stays focused on Suricata, Tetragon and opt-in application context rather than
general log routing. Output connectors emit only redacted, correlated incidents with stable
deduplication fingerprints. Future milestones depend on the evidence in the last column, and
Python remains the reference implementation throughout the migration.

## Get involved

Start with [CONTRIBUTION.md](CONTRIBUTION.md). Community PRs target **`develop`**.
The maintainer promotes reviewed releases to **`main`**. CI checks Python 3.13–3.15,
builds the package, scans the lockfile with OSV-Scanner and runs both controls in Docker.

For deeper reading, see [Suricata's EVE format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html),
[Suricata-Verify](https://github.com/OISF/suricata-verify) for engine regression testing
and [Tetragon](https://github.com/cilium/tetragon) for the runtime events on the roadmap.

Licensed under [GNU AGPL v3 only](LICENSE). Third-party tools retain their own licenses.
