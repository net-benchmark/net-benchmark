## v0.6.3 (2027-01-02)

### Feat

- draft GitHub Release with SHA256SUMS, and KEYS to verify it
- add a CycloneDX SBOM and a licence gate for every dependency
- **ci**: sign container image manifests with keyless cosign

### Fix

- **ssl_check**: judge revocation by the real clock, correct the RSA, DH and curve size limits
- **ssl_check**: count the last second of a certificate's validity period and round lifetime_days up
- **ssl_check**: fetch an unusable cached CRL again, cap the grade for missing forward secrecy only when no suite has it, and export null for unmeasured counts
- **ssl_check**: run every check against the server the handshake used, stop when it never answers, and report no wrong JARM fingerprint or 0-RTT result
- **ssl_check**: exit 2 on an unused --resolve, an empty --ports or --expected-issuer and unusable numbers, and correct the self_signed_rate and deprecated_tls_rate gates
- **ssl_check**: detect TLS 1.0 and 1.1 in --enumerate-protocol, and never report an untested version as unsupported
- **ssl_check**: report --simulate-clients as unavailable without the crypto extra
- **http_bench**: write null, not NaN, in --emit-summary
- **ssl_check**: export no data, not 0, for rates and timings that were not measured
- fail ssl thresholds on metrics without data, and exit 2 on --use-defaults with your own targets, resolvers or domains
- **ssl_check**: exit 2 on --require-valid-chain without --verify-chain, and on --resolve or several ports with --use-defaults
- **http_bench**: exit 2 on a concurrency or connection limit below 1, which hung or crashed
- **dns_benchmark**: exit 2 on every usage error, also where a dns command ran and measured nothing or something else
- **http_bench**: add https:// to bare hosts in --targets, accept lists that mix hosts and URLs, exit 2 on --iterations below 1
- **http_bench**: exit 2 on usage errors in benchmark, top, monitoring, compare and merge-load-test
- **http_bench**: export null, not NaN, in http compare JSON for a target that never responded
- **http_bench**: report no data, not 0, for p95, p99, jitter and consistency when nothing responded
- **dns_benchmark**: report no data, not 0, for statistics with no successful query
- **dns_benchmark**: consistency_score is 100, not 0, for a resolver with one successful query
- **ci**: wait for the registry to list a new image signature and attach an SBOM to releases
- **dns_benchmark**: dns top says failed resolvers are ranked last, not excluded
- **dns_benchmark**: export null in JSON and show N/A in PDF for a missing latency in dns benchmark
- **dns_benchmark**: show N/A and export null in dns top for a resolver with no successful query
- **dns_benchmark**: no NaN and no false winner in dns compare when a resolver has no successful query
- **dns_benchmark**: show N/A in dns monitoring for a resolver with no successful query
- **http_bench**: exit 2 when load-test --targets holds no target
- **http_bench**: exit 2 on every load-test validation error
- **http_bench**: treat empty load-test --formats as no exports
- **http_bench**: exit 2 when load-test --mode sustained is missing --rps
- **dns_benchmark**: keep DoH working on every monitoring check and accept long inline lists
- **dns_benchmark**: match DoT answers by message ID; earlier results with concurrency above 1 may be wrong
- **dns_benchmark**: sync sample_config AdGuard Family IPv6 (#107)
- **dns_benchmark**: correct AdGuard Family IPv6 address (#106)

## v0.6.2 (2026-10-10)

### Feat

- **ssl_check**: expose compute_host_grades as public API
- **ssl_check**: wire 0.6.2 checks into engine, CLI, and exporters
- **ssl_check**: certificate pin set generation (0.6.2 item 25)
- **ssl_check**: multi-SAN audit against active subdomains (0.6.2 item 27)
- **ssl_check**: full multi-store trust validation (0.6.2 item 22)
- **ssl_check**: JARM server fingerprinting (0.6.2 item 24)
- **ssl_check**: Server Side TLS profile compliance (0.6.2 item 21)
- **ssl_check**: SSL Labs-style grading (0.6.2 items 20-21)
- **ssl_check**: TLS 1.3 0-RTT timing (0.6.2 item 11)
- **ssl_check**: TLS deep introspection via CryptoLyzer (0.6.2 items 1-9)

### Fix

- **ssl_check**: pin localhost to IPv4 in tests that probe by hostname
- **ssl_check**: parse trust-store bundles per certificate and pick the matching AIA issuer
- **ssl_check**: cross-platform TCP_REFUSED test determinism

## v0.6.1 (2026-09-19)

### Feat

- **ssl_check**: SaaS-only PDF/Excel report branding
- **ssl_check**: chain of trust, revocation, enumeration, ct transparency, linting, topology checks
- **ci**: delete per-arch source tags after manifest publish

### Fix

- **release**: remove stale v0.6.1 changelog section
- **ssl_check**: fix mixed_fleet's same unreachable-target race
- **release**: pin changelog_start_rev to bypass unreachable v0.6.0 tag
- **ssl_check**: deterministic unreachable-target fixture
- **test**: make small_fleet unreachable target deterministic
- **release**: revert premature 0.6.1 version bump on main
- **docs**: pin Docker Image Version badge to the latest tag explicitly

## v0.6.0 (2026-09-10)

### BREAKING CHANGE

- every input-validation failure raises
click.UsageError, exit code 2, explicit message -- missing targets,
invalid --formats, missing targets file, malformed target, malformed
--resolve.

### Feat

- **ssl_check**: add ssl check CLI command
- **ssl_check**: add SSLAnalyzer, threshold reporting, and exporters
- **ssl_check**: add SSLCheckEngine, SSLResult, and policy evaluation
- **ssl_check**: add TLS handshake transport and certificate parsing

### Fix

- **ssl_check**: skip PDF tests gracefully when weasyprint isn't installed
- **gitignore**: remove obsolete src/net_benchmark/ssl_check/ exclusion
- **ci**: drop deprecated exit-code, keep exit-on (Scout warned about it in the last run)
- **ci**: add fail-fast: false to build matrices

### Refactor

- **http_bench**: migrate _parse_cert_der onto ssl_check's parser

## v0.5.6 (2026-09-07)

### Feat

- **ci**: push Docker images to joeovo/net-benchmark, not net-benchmark/net-benchmark

### Fix

- **docs**: correct stale Docker Hub namespace to joeovo/net-benchmark
- **ci**: cache pip in test matrix to reduce 3.11 leg resolver time
- **ci**: grant packages:write for ghcr.io, make Scout gate testable via dispatch
- **docs**: correct docker hub namespace to joeovo/net-benchmark

## v0.5.5 (2026-09-03)

### Feat

- docker image, build workflow, and k8s manifests

### Fix

- lift pillow cap to <13.0.0, resolves 13 HIGH + 5 MEDIUM CVEs

## v0.5.4 (2026-09-02)

### Fix

- add explicit encoding="utf-8" to file I/O in tests
- add explicit encoding="utf-8" to all file I/O in production code

## v0.5.3 (2026-09-02)

### BREAKING CHANGE

- BREAKING CHANGE: Python 3.9 and 3.10 are no longer supported.

### Feat

- drop Python 3.9/3.10 support, require Python >=3.11

### Fix

- **ci**: add missing .flake8 config file
- **ci**: make black/isort actual gates in make test
- **ci**: stop mypy.ini/pytest.ini from silently overriding pyproject.toml

## v0.5.2 (2026-08-15)

### Feat

- **http_bench_cli**: add distributed orchestration and expose it on the cli
- **http_bench_load_test**: add emit_empty_intervals and close windows on elapsed time
- **http_bench_core**: merge load test results across parallel workers

### Fix

- **dns_core**: invoke progress_callback outside the lock and isolate it

## v0.5.1 (2026-07-18)

### Feat

- **http_bench**: add load test engine with throughput/sustained/ramp-up modes
- **core**: add DoH endpoints for seven public resolvers

### Fix

- **docs**: remove jinja2 from autodoc_mock_imports

## v0.5.0 (2026-05-16)

### Feat

- **http**: release 0.5.0 — http benchmarking suite

### Fix

- **cli**: fix mypy no-redef error in ssl_group import
- **cli**: resolve mypy incompatible type error in ssl_group assignment
- **cli**: make ssl_check import conditional to avoid ci failures

## v0.4.3 (2026-05-09)

### Fix

- **exporters**: correct pdf export package name to net-benchmark[pdf]

## v0.4.2 (2026-05-08)

## v0.4.1 (2026-05-08)

### Feat

- **init**: initial release of net-benchmark 0.4.0
