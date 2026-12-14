<p align="center">
  <img src="docs/cipherbridge.svg" alt="CipherBridge — Deterministic IDS, eBPF Runtime Correlation & BYOK Incident Routing" width="100%">
</p>

<p align="center">
  <a href="https://github.com/kvzsolt/cipher-bridge/actions/workflows/ci.yml?query=branch%3Adevelop"><img alt="CI Status" src="https://img.shields.io/github/actions/workflow/status/kvzsolt/cipher-bridge/ci.yml?branch=develop&amp;style=flat-square&amp;label=CI&amp;logo=githubactions&amp;logoColor=white"></a>
  <a href="https://github.com/kvzsolt/cipher-bridge/releases/latest"><img alt="Latest Release" src="https://img.shields.io/github/v/release/kvzsolt/cipher-bridge?style=flat-square&amp;color=0d9488&amp;logo=github"></a>
  <a href="pyproject.toml"><img alt="Python 3.13+" src="https://img.shields.io/badge/python-3.13%2B-3776ab?style=flat-square&amp;logo=python&amp;logoColor=white"></a>
  <a href="pyproject.toml"><img alt="Zero Runtime Dependencies" src="https://img.shields.io/badge/runtime%20deps-0-10b981?style=flat-square"></a>
  <a href=".github/workflows/ci.yml"><img alt="OSV Scanned" src="https://img.shields.io/badge/supply%20chain-OSV%20verified-6366f1?style=flat-square&amp;logo=google&amp;logoColor=white"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-4758ab?style=flat-square&amp;logo=gnu&amp;logoColor=white"></a>
</p>

<h3 align="center">Deterministic network detection, eBPF kernel correlation, and BYOK incident routing.</h3>

<p align="center">
  <em>Start with two tiny captures and one reproducible verdict. Scale to redacted Suricata + Tetragon incidents delivered straight to your engineering workflow.</em>
</p>

<p align="center">
  <a href="#run-the-pair">Quick Start</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#inside-the-lab">How v0.1 Works</a> ·
  <a href="#roadmap">Roadmap (v0.1 → v2.0)</a> ·
  <a href="docs/ROADMAP.md">Technical Plan</a> ·
  <a href="CONTRIBUTING.md">Contribute</a> ·
  <a href="SECURITY.md">Security</a>
</p>

---

## Why CipherBridge?

Engineering teams running Linux workloads face a visibility gap between two specialized security engines:

- **Suricata** inspects wire-level packets and evaluates IDS signatures, but has zero visibility into which container, binary, or parent PID opened the socket.
- **Cilium Tetragon (eBPF)** traces kernel process execution, socket lifecycles, and TLS boundaries with minimal overhead, but does not evaluate network IDS rulesets.
- **Legacy SIEMs** charge by raw ingested gigabyte just to join those two streams—forcing teams to ship unredacted telemetry off-host and drown in duplicate alert storms.

**CipherBridge** closes that gap under a strict systems engineering contract: **every stage must prove deterministic behavior against synthetic offline fixtures before touching live production traffic.**

- **Fail-Closed Verification (`v0.1` Shipped):** Generates byte-identical Ethernet/IPv4/TCP/HTTP PCAP control pairs (`marker` + `control`) and verifies a real Suricata engine offline with zero Python runtime dependencies.
- **Redact-Before-Correlate (`v0.2–v0.3`):** Normalizes versioned Suricata EVE and Tetragon events, strips credentials and PII at the ingestion boundary, and links network alerts to exact kernel process lineage regardless of event arrival order.
- **Developer-Native Sinks (`v0.4–v0.6`):** Collapses alert bursts by deterministic fingerprint into **Webhook**, **Discord**, **Linear**, and **Sentry** incidents with bounded memory and sink backpressure.
- **Python Reference → Rust Data Plane → BYOK Control Plane (`v0.7–v2.0`):** Every Rust data-plane module matches the Python reference implementation on shared fixtures and verdicts—powering both the **100% self-hosted open-source stack (`v1.0`)** and the **Zero-Raw-Telemetry BYOK Cloud Control Plane (`v2.0`)**.

---

## Architecture

```mermaid
flowchart LR
    subgraph Edge["Workload Node / Edge Agent (Raw Telemetry Stays On-Host)"]
        S["Suricata IDS<br/>(EVE JSON & Rules)"]
        T["Tetragon eBPF<br/>(Process & Socket Lineage)"]
        A["Opt-in App Metadata<br/>(Bounded Local Socket)"]

        subgraph Core["CipherBridge Engine (Python Ref → Rust Binary)"]
            N["Versioned Normalizer<br/>& Edge Redactor"]
            C["Order-Independent<br/>Evidence Correlator"]
            D["Fingerprint Deduplicator<br/>& Bounded Queue"]
        end

        S --> N
        T --> N
        A -.-> N
        N --> C --> D
    end

    subgraph Control["BYOK Delivery & Control Plane"]
        SINKS["Engineering Sinks<br/>(Webhook · Discord · Linear · Sentry)"]
        LLM["Optional BYOK AI Triage<br/>(OpenAI · Anthropic · Gemini · Ollama)"]
        UI["Control Plane & Fleet Canary<br/>(Self-Hosted v1.0 · Cloud v2.0)"]
    end

    D -->|"Signed Redacted Incident"| SINKS
    D -. "Redacted Envelope Only" .-> LLM --> UI
    D -. "Health, Canary Verdicts & Graph" .-> UI
```

> [!IMPORTANT]
> **Scope of `v0.1` (Available Today):** Package `cipherbridge 0.1.0` ships the **offline Suricata verification loop**. It proves whether a real Suricata installation fires SID `4200001` on a deterministic synthetic marker flow while staying quiet on a paired health check. Live capture, TLS decryption, runtime collection, and traffic blocking are outside `v0.1`. Keep real traffic and secrets out of fixtures and reports—see [lab boundaries](SECURITY.md#lab-boundaries).

---

<a id="run-the-pair"></a>

## Quick Start (`v0.1`)

CipherBridge tests a real Suricata configuration against two synthetic HTTP flows. **Always run both controls with the exact same configuration**—the control catches an overly broad rule that alerts on everything, and the marker catches a silent or misconfigured engine.

| Synthetic Fixture | Wire Size | HTTP Request | Deterministic SHA-256 | Expected Verdict (`sid:4200001`) |
| :--- | :--- | :--- | :--- | :--- |
| **Marker** | `908 B` | `GET /cipherbridge-test` | `1940a27db3cf3434...` | **1 Alert** (`test_marker_detected: true`) |
| **Control** | `897 B` | `GET /health` | `907472875f8389d3...` | **0 Alerts** (`test_marker_detected: false`) |

### Option 1: Disposable Hardened Container (Zero Host Setup)

Build once and execute both controls inside a rootless (`65532:65532`), read-only, capability-dropped container with networking completely disabled:

```sh
git clone https://github.com/kvzsolt/cipher-bridge.git
cd cipher-bridge

docker build -t cipherbridge:local .
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777 \
  --entrypoint /bin/sh cipherbridge:local -ec '
    cipherbridge fixture --output marker.pcap
    cipherbridge fixture --negative --output control.pcap
    cipherbridge detect --pcap marker.pcap --output marker --expect alert
    cipherbridge detect --pcap control.pcap --output control --expect no-alert
  '
```

### Option 2: Local `uv` + Host Suricata

Requires **Python 3.13+**, [**uv**](https://docs.astral.sh/uv/), and **Git 2.42+** (SHA-256 repository support). Generating fixtures requires zero external binaries; running `detect` requires `suricata` (`7.0+` or `8.0+`) on `PATH` and a trusted `suricata.yaml`.

```sh
git clone https://github.com/kvzsolt/cipher-bridge.git
cd cipher-bridge
uv sync --locked --no-dev

lab="$(mktemp -d)"

uv run --locked --no-dev cipherbridge fixture --output "$lab/marker.pcap"
uv run --locked --no-dev cipherbridge fixture --negative --output "$lab/control.pcap"

uv run --locked --no-dev cipherbridge detect \
  --pcap "$lab/marker.pcap" --output "$lab/marker" --expect alert

uv run --locked --no-dev cipherbridge detect \
  --pcap "$lab/control.pcap" --output "$lab/control" --expect no-alert
```

Both `detect` runs exit with `0` when expectations match (`test_marker_detected` flips from `true` to `false`) and emit a single JSON verdict on `stdout` while keeping logs on `stderr`:

```json
{"test_marker_detected": false, "alerts": []}
```

> [!NOTE]
> Existing PCAP files and log directories are protected against overwrite. Use a fresh workspace for each run and inspect `$lab/marker/eve.json` to examine raw engine evidence.

---

<a id="inside-the-lab"></a>

## Inside the `v0.1` Verification Loop

1. **[Deterministic Packet Writer](src/cipherbridge/pcap.py):** Synthesizes ten Ethernet/IPv4/TCP frames (`SYN` → `HTTP 200 OK` → `FIN/ACK`) with fixed endpoints (`192.0.2.10:42000` → `198.51.100.20:80`), deterministic timestamps, and RFC 1071 IPv4/TCP checksums. Every run produces identical wire bytes without root privileges or a live interface.
2. **[Rule Preflight & Offline Runner](src/cipherbridge/suricata.py):** Parses the active ruleset using Suricata `DetectLoadSigFile` line-joining and quote/escape rules to confirm `sid:4200001` is genuinely active before invoking Suricata in single-threaded offline mode (`unix-command.enabled=no`).
3. **[Fail-Closed EVE Evaluator](src/cipherbridge/cli.py):** Reads `eve.json`, requires concrete traffic evidence (`alert` plus `flow` or `http` events—a `stats`-only log cannot pass as a quiet control), and compares **only SID `4200001`** against `--expect`. Engine-generated flow IDs may vary.

| Exit Code | Meaning | What to Check |
| :---: | :--- | :--- |
| `0` | Verdict matches `--expect` | Confirm the companion fixture passed under the same configuration. |
| `1` | Engine ran cleanly, marker verdict differed | Inspect the selected PCAP, rule definition, and `eve.json` alert records. |
| `2` | Input, configuration, engine, or evidence error | Read `stderr`, verify `flow`/`http` logging in `suricata.yaml`, and use a fresh output path. |

The default configuration path is `/etc/suricata/suricata.yaml` (override via `SURICATA_CONFIG` or `--config PATH`). Configure one regular, unthreaded `eve.json` with `alert` and either `flow` or `http` events. Use `--rules PATH` to test an alternative ruleset declaring `sid:4200001` exclusively for that run.

---

<a id="roadmap"></a>

## Roadmap (`v0.1` → `v2.0`)

Every milestone ships only when the verification gate in the right-hand column passes. Input scope stays focused on **Suricata**, **Tetragon**, and **opt-in application context** rather than general-purpose log routing. Output connectors emit only redacted, correlated incidents with stable deduplication fingerprints. Python remains the reference implementation throughout the Rust migration.

For deep-dive module specifications, architecture diagrams, Zero-Knowledge vs. Cloud-Vaulted BYOK execution modes, and `v2.0` SaaS plan tiers, read the **[Full Technical & Product Roadmap (`docs/ROADMAP.md`)](docs/ROADMAP.md)**.

### Phase 1 · Core Pipeline & Rust Data Plane (`v0.1` – `v0.7`)

| Version | Milestone | How We Know It Works |
| :--- | :--- | :--- |
| **`v0.1`** | **Offline detection** *(Shipped)* | The installed wheel and real Suricata agree on both deterministic fixtures. |
| `v0.2` | Versioned EVE and Tetragon events | Sanitized fixtures round-trip with source identity, redaction rules, and missing fields preserved. |
| `v0.3` | Evidence-based correlation | Replaying reordered events gives the same links. Ambiguous matches stay unresolved. |
| `v0.4` | Developer output connectors | Correlated bursts collapse by fingerprint into deterministic **Webhook**, **Discord**, **Linear**, and **Sentry** payloads. |
| `v0.5` | Opt-in application metadata | An authorized lab can limit fields, enrich incidents, expire records, and disconnect cleanly. |
| `v0.6` | Bounded streaming | Burst tests account for losses and sink backpressure while reporting latency, throughput, and memory use. |
| `v0.7` | Incremental Rust port | Each ported module matches the Python reference on shared fixtures, links, and sink payloads. |

### Phase 2 · Self-Hosted BYOK Control Plane & Hosted Cloud (`v0.8` – `v2.0`)

| Version | Milestone | How We Know It Works |
| :--- | :--- | :--- |
| `v0.8` | BYOK Vault & redacted AI triage | Envelope-encrypted user keys drive sinks and optional LLM triage strictly on redacted incident JSON—never raw logs. |
| `v0.9` | Policy router & self-hosted dashboard | Declarative routing rules, Incident Graph Explorer, Connector Vault, and Agent Health UI run via one `docker compose up`. |
| **`v1.0`** | **Self-Hosted Open-Source GA** | Single-binary Rust edge agent + self-hosted Control Plane pass soak tests, OSV checks, and signed SBOM verification. |
| `v1.x` | Fleet mTLS & Continuous Canary (`v1.1–v1.8`) | Multi-node mTLS enrollment, browser trace playground, GitOps policy sync, and scheduled synthetic `sid:4200001`-style fleet canaries. |
| **`v2.0`** | **Hosted BYOK Cloud Platform GA** | EU-resident multi-tenant Control Plane with Cloud-Vaulted & Zero-Knowledge Edge BYOK modes, RBAC, metering, and SLA tiers. |

---

## Get Involved

Start with [CONTRIBUTING.md](CONTRIBUTING.md). Community pull requests target **`develop`**; the maintainer promotes reviewed releases to **`main`**. CI checks Python `3.13–3.15`, builds source and wheel distributions, scans `uv.lock` with `OSV-Scanner`, and executes both fixtures against Suricata inside a network-isolated container.

For background on the engines in our pipeline, see [Suricata's EVE JSON format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html), [Suricata-Verify](https://github.com/OISF/suricata-verify), and [Cilium Tetragon](https://github.com/cilium/tetragon).

Report vulnerabilities privately via [SECURITY.md](SECURITY.md). Core engine licensed under [GNU AGPL v3 only](LICENSE); third-party tools retain their own licenses.
