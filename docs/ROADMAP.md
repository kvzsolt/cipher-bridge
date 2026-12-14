# CipherBridge Technical & Product Roadmap (`v0.1` → `v2.0`)

CipherBridge evolves from a zero-dependency offline Suricata verification loop (`v0.1`) into an open-source, self-hostable **Security Correlation & Observability Platform (`v1.0`)** and a **Zero-Raw-Telemetry BYOK Cloud Control Plane (`v2.0`)**.

---

## Core Architectural Invariants

1. **Deterministic Verification Before Live Telemetry:** No ingestion parser, correlation state machine, redaction rule, or output connector merges without offline deterministic fixtures proving both positive and negative controls.
2. **Redact-Before-Correlate:** Credentials, cookies, bearer tokens, query secrets, and sensitive CLI/environment values are stripped or replaced with keyed HMAC tombstones at the ingestion boundary—before reaching correlation memory, disk, external sinks, or optional LLMs.
3. **Focused Ingestion Scope:** CipherBridge intentionally ingests **Suricata**, **Cilium Tetragon (eBPF)**, and **bounded opt-in application context**—never arbitrary unstructured application logs. Narrow ingestion guarantees strict schemas, bounded memory, and high-signal joins.
4. **Python Reference → Rust Data Plane:** Python 3.13+ serves as the readable, executable specification. Every performance-critical data-plane module ported to Rust (`v0.7`) is verified via differential conformance tests against the Python reference.
5. **Deterministic-First, BYOK AI-Second:** LLMs never sit in the hot detection or correlation path. Optional Bring-Your-Own-Key (BYOK) AI triage runs strictly post-correlation on deduplicated, redacted incident envelopes.

---

## Stage 1 · Core Pipeline & Rust Data Plane (`v0.1` – `v0.7`)

### `v0.1` — Deterministic Offline Suricata Verification *(Shipped)*
- Synthetic 10-frame Ethernet/IPv4/TCP/HTTP PCAP generator (`marker` vs. `control`) with RFC 1071 checksums and locked SHA-256 digests.
- `DetectLoadSigFile`-faithful Suricata rule preflight validator and fail-closed `eve.json` traffic evidence evaluator.
- Zero third-party Python runtime dependencies; rootless `--network none` Docker smoke pipeline.

### `v0.2` — Versioned Schemas & Edge Redaction
- **Canonical Event Envelopes (`schema_version: "1.0"`):**
  - **Suricata EVE:** `alert`, `flow`, `http`, `dns`, and `tls` records normalized to nanosecond timestamps, 5-tuple, `flow_id`, `community_id`, SNI, and JA3/JA4 metadata while preserving source identity and explicit missing-field semantics.
  - **Cilium Tetragon:** `process_exec`, `process_exit`, and socket `process_kprobe` / tracepoint records normalized with `exec_id`, `parent_exec_id`, `pid`, `uid`, `binary`, container/pod identifiers, network namespace (`netns`), and socket 5-tuple.
- **Deterministic Edge Redactor:**
  - Strips `Authorization`, `Cookie`, `Set-Cookie`, sensitive URL query parameters, secret CLI flags, and environment variables prior to correlation.
  - Supports keyed `HMAC-SHA256` tombstones (`[REDACTED:8hex]`) using an ephemeral or operator-supplied salt so equality joins remain testable without exposing plaintext values.
- **Exit Gate:** Golden fixture corpus covering malformed records, missing optional fields, and embedded credentials round-trips cleanly with zero secret leakage.

### `v0.3` — Order-Independent Evidence Correlation
- **Sliding-Window State Machine:** Joins Suricata network flows/alerts with Tetragon socket and process ancestry events across `(host_id, netns_or_ip, proto, src_ip, src_port, dst_ip, dst_port)` within a bounded monotonic skew window (absorbing userspace EVE flush latency vs. kernel ringbuffer timestamps).
- **Explicit Three-State Resolution:**
  - `CONFIRMED`: Unique 1-to-1 socket + timestamp window match linking wire alert to exact `exec_id` process lineage.
  - `AMBIGUOUS`: Ephemeral port reuse or overlapping candidate processes within the skew window—candidates are counted, never guessed.
  - `UNCORRELATED`: Wire-only detections (e.g., perimeter scan dropped before socket accept) or kernel-only anomalies.
- **Exit Gate:** Shuffling multi-hundred-event Suricata + Tetragon replay traces across arbitrary arrival permutations produces identical `CorrelatedIncident` sets.

### `v0.4` — Developer Output Connectors & Fingerprint Deduplication
- **Alert-Storm Collapse:** Computes a stable deduplication fingerprint (`BLAKE2b-128` over signature ID, normalized binary lineage, destination identity, and correlation state) with configurable cooldown windows (`first_seen`, `last_seen`, `hit_count`, `sample_flow_ids`).
- **First-Class Engineering Sinks (BYOK):**
  - **Webhook:** Versioned JSON delivery signed via `X-CipherBridge-Signature-256` (`HMAC-SHA256`) and deterministic `Idempotency-Key` headers.
  - **Discord:** Compact incident embeds displaying severity, Suricata signature, redacted HTTP/TLS target, kernel process tree, and deduplicated hit count.
  - **Linear:** GraphQL issue creation and deduplicated comment rollups mapped to team, labels, and priority thresholds.
  - **Sentry:** Structured event/breadcrumb ingestion linking network exploit signatures directly to runtime process context.
- **Exit Gate:** Synthetic 10,000-alert burst collapses deterministically into quota-safe, byte-reproducible sink payloads verified offline.

### `v0.5` — Opt-In Application Metadata
- **Zero-Coupling Local Socket:** Non-blocking local Unix socket accepting bounded (`<= 2 KB`) opt-in context frames keyed by `(pid, local_port)` or `trace_id`.
- **Permissive Client Wire Contract:** Wire specification and thin helper emitters published under a permissive license (`Apache-2.0`) so commercial or closed-source services can emit allowlisted tags (`service_name`, `route_template`, `tenant_hash`, `deploy_sha`) without copyleft friction.
- **Hard Privacy & Lifecycle Bounds:** Strict field allowlist, automatic TTL expiration, and clean disconnect handling that never blocks the host application.

### `v0.6` — Bounded Live Streaming & Sink Backpressure
- **Async Live Readers:** Structured `asyncio.TaskGroup` ingestion for live Suricata EVE sockets/files and Tetragon gRPC/JSON streams.
- **Backpressure & Fault Isolation:** Fixed-capacity ring buffers between ingestion, correlation, and per-sink workers. Downstream `HTTP 429` or timeouts trigger per-sink exponential backoff and circuit breaking without stalling other sinks or allowing unbounded memory growth.
- **Self-Observability:** OpenMetrics / Prometheus counters for ingestion rate, redactions, correlation states, queue depth, p99 latency, RSS memory, and accounted drops.

### `v0.7` — Incremental Rust Data-Plane Port (`cipherbridge-agent`)
- **Static Edge Binary:** Port hot-path modules (normalizer, redactor, sliding-window correlator, fingerprint deduplicator, and async TLS sink dispatcher) to Rust (`tokio`, `serde`, `rustls`, static musl target).
- **Differential Conformance Suite:** CI executes the shared fixture corpus against both the Python reference implementation and the Rust binary, requiring identical normalized records, correlation links, fingerprints, and outbound sink payloads.

---

## Stage 2 · Self-Hosted BYOK Control Plane (`v0.8` – `v1.0`)

### `v0.8` — Envelope-Encrypted BYOK Vault & Post-Correlation AI Triage
- **Encrypted Credential Vault:** AES-256-GCM envelope encryption for user-supplied sink tokens (Linear, Sentry, Discord, Webhooks) and optional LLM provider keys (**OpenAI, Anthropic, Google Gemini, or local Ollama**).
- **Redacted-Only AI Triage:** When enabled, the LLM receives only the deduplicated, redacted `CorrelatedIncident` JSON envelope to generate concise developer remediation summaries and candidate Suricata / Tetragon policy tuning snippets.

### `v0.9` — Declarative Policy Router & Self-Hosted Web UI
- **Policy Routing Engine:** Declarative rules (`cipherbridge.yaml` + UI) routing incidents by correlation state, severity, signature family, binary path, or service tag to specific sinks.
- **Control Plane Dashboard:**
  - **Incident Graph Explorer:** Visualizes packet alert ↔ network flow ↔ Tetragon process ancestry ↔ opt-in route template.
  - **Connector Vault & Synthetic Canary:** One-click synthetic verification firing a `sid:4200001`-class test incident through redaction and sink delivery.
  - **Agent Health Monitor:** Live throughput, backpressure drop counters, memory ceilings, and engine versions.

### `v1.0` — Self-Hosted Open-Source GA
- Single-command `docker compose up` deployment, Kubernetes DaemonSet + Helm chart for `cipherbridge-agent`, signed container images, CycloneDX/SPDX SBOMs, and stable `v1` schemas.

---

## Stage 3 · Hosted BYOK Website & Hybrid Cloud Platform (`v1.1` – `v2.0`)

### Hybrid "Zero-Raw-Telemetry" Cloud Architecture

Traditional cloud SIEMs fail engineering teams on cost (`$/GB` raw log ingestion) and compliance (shipping sensitive wire/process payloads off-premise). CipherBridge Cloud separates the **Edge Data Plane** from the **Hosted Control Plane**:

1. **Edge Data Plane (`cipherbridge-agent` on customer Linux VMs / Kubernetes):** Processes Suricata + Tetragon streams locally in RAM, redacts secrets on-host, correlates events, and drops 99.9% of unactionable noise before egress.
2. **Hosted Cloud Control Plane (EU-Resident, GDPR-Native):** Orchestrates multi-node mTLS fleet enrollment, centralized policy routing, cross-node incident timelines, team workflows, and continuous synthetic fleet verification.
3. **Dual BYOK Execution Modes:**
   - **Cloud-Vaulted BYOK (Turnkey Convenience):** Tenant sink tokens and LLM keys are KMS envelope-encrypted per organization in CipherBridge Cloud. Edge agents forward only ~2–4 KB redacted correlated incident envelopes for cloud AI triage and sink dispatch.
   - **Zero-Knowledge Edge BYOK (High-Security / Regulated Teams):** Linear, Sentry, Discord, and local/VPC LLM keys remain exclusively on the customer's edge nodes. Edge agents dispatch incidents directly to sinks and send only incident metadata hashes, health metrics, and canary verdicts to the hosted dashboard.

### Milestone Progression (`v1.1` – `v2.0`)

- **`v1.1` — Public Website & Interactive Browser Playground:** Marketing site featuring an interactive in-browser trace lab (e.g., *SSRF → cloud metadata credential access*, *container RCE → reverse shell*) comparing raw Suricata vs. raw Tetragon vs. CipherBridge correlated output with live Linear/Sentry/Discord card previews.
- **`v1.3` — Multi-Tenant Cloud Control Plane Beta (EU Residency):** Strict tenant-isolated PostgreSQL (Row-Level Security), GitHub/Google/Passkey authentication, one-command agent bootstrap (`cipherbridge-agent enroll`) issuing short-lived mTLS client certificates, and centralized policy/connector management.
- **`v1.5` — Continuous Fleet Canary:** Productizes `v0.1`'s synthetic verification philosophy across live infrastructure—scheduled, isolated canary checks continuously verify that Suricata rules, Tetragon sensors, redaction rules, and downstream sinks have not silently degraded after kernel or package upgrades.
- **`v1.8` — GitOps Policy Sync, RBAC Audit Trail & Metering:** Two-way GitHub repository sync for declarative routing policies, immutable organization audit logs, and node-based Stripe subscription billing.
- **`v2.0` — Hosted BYOK Cloud Platform GA:** Multi-tier commercial release with SLA guarantees, Zero-Knowledge Edge BYOK mode, Slack/PagerDuty/Jira/OCSF enterprise connectors, and compliance exports.

---

## `v2.0` Packaging & BYOK Plan Matrix

Because tenants supply their own sink integrations and optional LLM API keys, infrastructure costs scale cleanly with **protected nodes** and **governance capabilities** rather than punitive per-gigabyte log taxes:

| Capability | **Community (OSS)** | **Cloud Starter** | **Cloud Pro** | **Cloud Team** | **Enterprise** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Deployment** | Self-Hosted (`AGPL-3.0-only`) | Hosted Cloud (EU) | Hosted Cloud (EU) | Hosted Cloud (EU) | Cloud / Dedicated / On-Prem |
| **Protected Nodes** | Unlimited (Self-managed) | Up to 2 nodes | 5 nodes (+per-node add-on) | 20 nodes (+per-node add-on) | Custom fleet volume |
| **Core Correlation** | Suricata + Tetragon + App | Suricata + Tetragon + App | Suricata + Tetragon + App | Suricata + Tetragon + App | Suricata + Tetragon + App |
| **Output Connectors** | Webhook, Discord, Linear, Sentry | Webhook, Discord | Webhook, Discord, Linear, Sentry | All + Slack, PagerDuty, Jira | Custom SIEM / OCSF / Splunk |
| **BYOK Execution Mode** | Self-managed keys & local Ollama | Cloud-Vaulted BYOK | Cloud-Vaulted BYOK | Cloud-Vaulted + **Zero-Knowledge Edge BYOK** | Zero-Knowledge Edge + Private VPC LLM |
| **Redacted Incident Retention** | Self-managed storage | 7 days | 30 days | 90 days | Custom (1–7 years) |
| **Continuous Fleet Canary** | Manual CLI (`cipherbridge detect`) | Daily health check | Hourly pipeline canary | 15-min synthetic canary + drift alerts | Continuous SLA compliance proof |
| **Team & Governance** | Local instance auth | 1 seat (GitHub/Google SSO) | Up to 5 seats | Unlimited seats, RBAC, GitOps policy sync | SAML/OIDC, Audit Log streaming, Commercial License |
