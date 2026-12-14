# Contributing to CipherBridge

A small, reproducible example makes a great first contribution. If a fixture behaves differently
on your system, tell us which command you ran, which engine you used and which verdict changed.

## From an idea to a merge

1. For a bug fix, start with a focused PR. For a protocol, dependency or public interface change,
   open an issue first so the maintainer can weigh the cost and compatibility impact.
2. Fork the repository. Branch from the latest upstream `develop`. Use a short name such as
   `fix/eve-empty-input` or `docs/lab-setup`.
3. Keep one purpose per PR. Use imperative commit subjects. Include relevant documentation,
   lockfile changes and the smallest test that demonstrates the behavior.
4. Target **`develop`**. Describe what changed, how you verified it, which checks you skipped
   and any risk to users. Label an intentional change to fixture bytes, output fields or exit codes.
5. Address review comments. [@kvzsolt](https://github.com/kvzsolt) owns the upstream code,
   reviews external contributions and decides what merges and ships. Only an upstream release PR
   from `develop` goes into `main`. Keep the shared `develop` branch after merging a release.

## Get a working checkout

With **Git 2.42 or newer** (required because this repository uses Git's SHA-256 object format),
[uv](https://docs.astral.sh/uv/) and Python 3.13 or newer, run these commands in your fork.

```sh
git remote add upstream https://github.com/kvzsolt/cipher-bridge.git
git fetch upstream develop
git switch -c fix/eve-empty-input upstream/develop
uv sync --locked
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked pytest -q -rs
uv build
```

Add the upstream remote once. Use `uv run --locked ruff format .` for formatting.
For a change to the packet writer, signature, EVE reader or runner, use both
[real-engine controls](README.md#run-the-pair). Record the engine version and each verdict.
A local skip means that part of the integration remains unverified.

## Python conventions

- **Readability.** Follow [PEP 8](https://peps.python.org/pep-0008/) and the Ruff settings in
  `pyproject.toml`. Use four spaces, a 100-column project limit, grouped imports, descriptive
  `snake_case` functions, `PascalCase` types and `UPPER_CASE` constants. Document public behavior,
  units, failure modes and the reason behind non-obvious protocol choices.
- **Types.** Annotate public parameters and returns. Prefer standard collections, `X | None`,
  `pathlib.Path` and modern generic syntax when it expresses a real relationship. Keep untrusted
  JSON as `object` until validated. Reject malformed IDs and unexpected shapes explicitly.
  Use immutable, slotted, keyword-only dataclasses for internal values.
- **OOP with a purpose.** A packet endpoint is a value object. A resource that owns state or
  needs cleanup can justify a class and a context manager. Checksums and other pure transforms
  belong in functions. Favor composition and a shallow call graph. Add abstractions after an
  actual second implementation or a repeated pattern makes the contract clear.
- **Package boundaries.** Keep byte construction independent of the CLI and engine. Localize
  filesystem and process work to clear I/O boundaries. Each importable package has a meaningful
  `__init__.py` with a deliberate public surface. Keep imports free of operational side effects.
  Route both entry points through one `main`. Use explicit imports and review changes to `__all__`.
- **Failures and diagnostics.** Catch specific exceptions where recovery or context is possible.
  Chain causes with `raise ... from err`. Use module loggers, bounded context and stderr.
  Reserve detection stdout for a single JSON result. Omit raw records, secrets and auth headers
  from errors, logs and object representations.
- **Resources.** Pass argument arrays to subprocesses, verify the return status, set a deadline
  and use fresh output paths. Manage files with context managers. Keep the current CLI synchronous.
  If future work needs concurrency, use bounded queues, structured cancellation and
  `asyncio.TaskGroup`. Keep blocking I/O off the event loop.

### Applying SOLID during review

| Principle | Question to ask |
| --- | --- |
| Single responsibility | Can an EVE field change stay inside the reader? |
| Open/closed | Can a second real data source adapt to the same event contract? |
| Liskov substitution | Would callers see the same units, errors and missing-data semantics from either implementation? |
| Interface segregation | Does the consumer depend only on the operations it actually calls? |
| Dependency inversion | Can pure decisions operate on validated values without importing an engine or filesystem adapter? |

Prefer a narrow callable or `Protocol` at a real variation point. Avoid speculative factories,
pass-through layers, deep inheritance and general frameworks for a single fixed fixture.

## Dependencies and reproducibility

The Python runtime currently uses the standard library. Suricata is a separate executable.
Keep formatting, testing and build tools outside the runtime dependency list.
For a new dependency, document the gap in the standard library, alternatives considered,
maintenance activity, license compatibility, security history and transitive or platform cost.
A schema library can earn its place when multiple external formats make manual validation risky.

Use `uv add` or `uv add --dev` for approved additions. Commit `pyproject.toml` and `uv.lock`
together, review the diff and run the scanner. Keep workflow permissions minimal, pin actions
to full commit SHAs with version comments and review automated updates. Fork workflows must
run without repository secrets. Never execute contributor code in a privileged target workflow.

## Test the behavior that matters

Choose the order of implementation and tests that works for you. The review bar is evidence for
the primary behavior and high-impact failure paths. There is no numerical coverage target.

| Change | Minimum useful evidence |
| --- | --- |
| Serialization | Repeated bytes, valid packet lengths and checksums, marker and control paths |
| EVE or CLI | Valid result, mismatched expectation and a malformed or missing evidence case |
| Detection or distribution | Positive and negative runs with a real engine using the bundled signature from the installed wheel |
| Container or workflow | Build a clean image and run it without a network. Check the relevant CI job. |
| Performance | Same input and environment before and after, including units and sample size |

Use temporary paths and synthetic data. Prefer one focused regression test over copies for each
implementation detail. Compare stable fields across engine versions. Keep the fixture pair useful
as a shared reference for future implementations.

## Rights, licensing and responsible disclosure

By submitting a contribution (pull request, patch or documentation), you confirm that you have the
legal right to submit the work under [AGPL-3.0-only](LICENSE), retain copyright in your own
contribution, and grant the upstream maintainer ([@kvzsolt](https://github.com/kvzsolt)) a
perpetual, worldwide, non-exclusive, royalty-free, irrevocable license to use, modify, distribute,
sublicense and relicense the contribution across open-source distributions (including `AGPL-3.0-only`
for the core engine and permissive `Apache-2.0` / `MIT` client wire specifications or SDKs) as well
as hosted and commercial CipherBridge editions. Retain applicable attribution and disclose the
origin and license of any third-party material.

Use the [private security channel](SECURITY.md) for vulnerabilities. Keep real captures, tokens,
TLS material and customer data out of issues, fixtures, commits and test output.
