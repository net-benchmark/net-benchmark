## v0.6.3 (2027-01-02)

### DoT results from earlier versions

DNS-over-TLS (`--dot`) results taken with 0.4.0 to 0.6.2 may be wrong if more
than one query ran at a time. That is the default for `dns benchmark`,
`dns compare` and `dns top`, and always the case for `dns monitoring`.

- Some queries were recorded as successful with another query's answers, TTL
  and latency. Exported files carry no sign of it.
- Failure counts and latency were also affected: queries failed on the shared
  connection and were retried, and extra TLS handshakes were counted as latency.
- Runs with `--max-concurrent 1` are not affected. Neither are plain DNS and DoH.

Repeat any DoT measurement you rely on, and do not compare new DoT results with
old ones: latency is usually lower now.

DoT also behaves differently from this version on: all queries to a resolver
share one connection, and only the query that opens it includes the TLS
handshake in its latency.

### `http load-test` usage errors now exit 2

These mistakes used to print an error and exit 0, so a CI job passed without
sending a single request. They now exit 2:

- no `--targets` and no `--use-defaults`, or targets that cannot be loaded
- a `--targets` value with no target in it, such as `,`
- `--mode sustained` without `--rps`, or with `--rps 0`
- `--workers` below 1
- `--start-at` together with `--start-delay`
- an unknown name in `--formats`

Such a job now fails until its options are fixed. The message goes to stderr
and starts with `Error:` instead of `[-]`.

### The other `http` commands: usage errors now exit 2 too

`http benchmark`, `http top`, `http monitoring`, `http compare` and
`http merge-load-test` had the same problem: for most of these mistakes they
printed the error and exited 0, so a misconfigured CI gate passed. A few crashed
with exit 1, such as `--assert status=abc`, or ran anyway, such as an empty
`--auth`. They all exit 2 now, as `ssl check` has since 0.6.0:

- no targets, or a targets file that does not exist. A single value that is not
  a URL is read as a file when it contains a slash or ends in `.txt`, `.csv`,
  `.list`, `.conf`, `.yaml` or `.yml`. Any other is taken as a host name, so a
  missing `urls.json` is not reported
- an unknown name in `--formats` (`http benchmark` takes `--json`, not
  `--formats json`)
- an unknown or malformed `--assert`, `--auth` or `--cookie`
- `--body` together with `--body-file`, or a body file that cannot be read
- fewer than two targets for `http compare`

A targets file with no URLs in it, only blank lines or comments, also exits 2
with "No targets found", in every `http` command that takes `--targets`.
`http benchmark`, `http top` and `http monitoring` crashed on it, and
`http load-test` passed its `--threshold` without sending a request.

`http benchmark` now checks `--threshold` before the first request, as it
already did for `--expected-status`. A mistyped metric name was reported only
after the whole run.

What a valid `--assert` does has not changed: the result is written to the raw
CSV and the JSON file, not shown on screen, and a failed assertion never affects
the exit code. Use `--threshold` to fail a job.

For code that imports the module: `TargetManager.parse_targets_input` in
`http_bench.core` now raises `ValueError` when the input holds no target, as it
already did for an empty string. It used to return a `TargetManager` whose
`targets` was an empty list, or `[""]` for a blank string.

### `dns` usage errors now exit 2 too

Every `dns` command now exits 2 on a mistake in its options, before the first
query. Most of these mistakes used to print an error and exit 0, or to run and
measure something else, so a CI job passed:

- no `--resolvers` or `--domains` where they are needed, or a value that cannot
  be loaded or holds no entry
- a domains file that does not exist. A value that contains a slash or ends in
  `.txt`, `.csv`, `.json`, `.list`, `.conf`, `.yaml` or `.yml` is no longer
  queried as a domain name
- an empty `--domains ''`, which `dns top`, `dns compare` and `dns monitoring`
  took for the sample domains
- a resolver that is neither an IP address nor a known name. `dns compare`
  skipped it and compared the others. With `--dot` or `--doh`, a host name in a
  list of resolvers is still accepted
- an unknown name in `--formats`, `--record-types` or `--category`
- `--doh-url` without `--doh`, which measured plain DNS or DoT
- a number out of range, such as `--iterations 0` or `--timeout 0`.
  `--max-concurrent 0` and `dns monitoring --duration -1` never ended
- an `--output` in a folder that does not exist. `dns top` and `dns compare`
  noticed only after the whole run. `dns benchmark` still creates its folder

For code that imports the module: `ResolverManager.parse_resolvers_input` and
`DomainManager.parse_domains_input` in `dns_benchmark.core` now raise
`ValueError` when the input holds no entry. They used to return an empty list.

### `ssl check` refuses options it used to ignore

These combinations ran without the check they asked for and exited 0, so a job
with `--threshold 'success_rate>=100'` could pass when it should have failed.
They now exit 2 before any connection is made:

- `--require-valid-chain` without `--verify-chain`: the chain was never
  checked. Add `--verify-chain`
- `--resolve` with `--use-defaults`: the built-in targets were not pinned to the
  given address. Use `--targets`
- `--all-ports`, or `--ports` with more than one port, with `--use-defaults`:
  only the first port was checked. Use `--targets`
- `--resolve` for a host that is not among the targets, or a second one for the
  same host and port: the target was checked at another address. Upper and lower
  case no longer matter, so `API.example.com` now pins `api.example.com`
- an empty `--ports`: port 443 was checked instead
- an empty `--expected-issuer`: every certificate matched

The last two happen when a CI variable is not set, as in `--ports "$PORTS"`.

If a job used `--require-valid-chain` alone, its earlier passes say nothing
about the chain. Once `--verify-chain` is added, it may fail for a real reason.

These values exit 2 as well. `--max-concurrent 0` never ended, and most of the
others crashed or made every check fail:

- `--max-concurrent` and `--crypto-executor-workers` below 1
- a timeout that is 0, negative or `nan`

A mistyped metric in `--threshold` is now reported before the first connection,
not after the whole scan.

### `ssl check` sees TLS 1.0 and 1.1

**`--threshold 'deprecated_tls_rate==0'` can now fail for a server that passed
before.** It looked only at the version that was negotiated, and that is the
newest one. A server with TLS 1.0 or 1.1 still enabled next to TLS 1.3 passed.
With this threshold, `ssl check` now makes one more handshake per target that
offers only the old versions. With `--enumerate-protocol` or
`--deep-introspection` it uses their result instead, and the count "Deprecated
TLS" on the screen and `deprecated_tls_targets` in the JSON file follow it too.
If the answer cannot be determined, the threshold fails and says so.

A server that supports nothing newer than TLS 1.1 was reported as `tls_error`,
without a certificate. It is now measured, and flagged as deprecated unless
`--allow-deprecated-tls` is given. That option had no effect before.

`success_rate` still judges the negotiated version only.

New in the JSON file: `deprecated_tls_supported` and `deprecated_tls_error`. New
as the last column of the raw CSV: `deprecated_tls_supported`.

For code that imports the module: `SSLCheckEngine(check_deprecated_tls=True)`
makes the extra handshake. It is off by default.

### `ssl check --resolve` and `--sni-hostname` now apply to every check

With `--resolve`, `--deep-introspection`, `--simulate-clients`, `--jarm` and
`--measure-0rtt` looked the name up in DNS and tested that server, not the pinned
one. With `--sni-hostname`, `--measure-0rtt` connected to that host, and the other
three did not send the name. All of them now connect to the address the handshake
used and send the same name. **Repeat such results, and any `--grade` that was
made with `--deep-introspection` and `--resolve`.**

### `ssl check --deep-introspection` stops on a server that does not answer

A server that accepted connections and then stayed silent kept the check busy for
more than four minutes, whatever the timeouts. `--deep-introspection` and
`--simulate-clients` are now skipped if the handshake timed out, and stop after
ten unanswered handshakes in a row. `error` in the JSON file gives the reason.
They also use `--handshake-timeout` if it is shorter than their own 5 seconds.

### `ssl check --jarm`: an error instead of a fingerprint of zeros

- A target that could not be reached, or did not answer in time, got the all-zero
  fingerprint without an error. It now has no fingerprint, and `error` says why. A
  server that answers but does not speak TLS still has the all-zero fingerprint
- With `HTTPS_PROXY` set, the scan went through the proxy, also for hosts in
  `NO_PROXY`, and a proxy error gave the same zeros. It now connects directly, like
  every other handshake of `ssl check`

### `ssl check --measure-0rtt` could report accepted early data as rejected

One TLS session was offered twice. A server that accepts early data only once per
session, which is OpenSSL's default, was therefore reported as `rejected`.
**Repeat any check that said `rejected`.** The check now makes one more
connection, four instead of three, to get a session of its own for early data.

`early_data_savings_ms`, and `zero_rtt_savings_ms` in the CSV, were filled in even
when no early data had been accepted or sent. They are now empty unless the
server accepted it. A target without TLS 1.3 is reported at once, not as a
timeout after 10 seconds.

### `ssl check --check-revocation` could miss a revoked certificate

If a CA had once served a CRL with a bad signature, or one that was out of date,
that copy stayed in the cache for up to six hours. A revoked certificate passed
during that time, also after the CA had fixed its CRL. Such a copy is no longer
cached, and one that an earlier version cached is fetched again.

### `ssl check --as-of` could pass a revoked certificate

With `--check-revocation` and a future `--as-of`, the CRL or OCSP answer was
compared with that date instead of the current time. A date after the answer's
next update made it out of date, and a certificate that is revoked today passed
with exit 0. The current time is now always used.

**A job with a future `--as-of` that passed before can now fail. Repeat such
checks.** `--as-of` still applies to everything else, such as expiry and lifetime.

### `ssl check` counted certificate lifetimes one day short

A certificate is valid from notBefore through notAfter, last second included, and
a started day counts as a full day (CA/Browser Forum Baseline Requirements,
6.3.2). `ssl check` left that second out and rounded down.

**`cert_lifetime_days` in the raw CSV is now one higher than in 0.6.2, for every
certificate.** A 90-day certificate shows 90, not 89. `lifetime_days` in the JSON
file and "Lifetime days" in Excel change the same way. Do not compare them with
earlier exports.

**A job that passed before can now fail** for a certificate whose two dates are a
whole number of days apart. One that ends a second earlier keeps its result:

- exactly 200 days is over the 200-day limit: `cert_lifetime_verdict` is
  `non_compliant`, and `--threshold 'lifetime_compliant_rate>=100'` fails. The
  other limits, and `fails_at_next_renewal`, work the same way
- `--max-lifetime-days 90` flags exactly 90 days, which is what
  `openssl req -x509 -days 90` creates. Use 91 to allow it
- `--check-mozilla-profiles` reports a lifetime of exactly the profile's maximum
- exactly 7 days is no longer short-lived, so `--require-revocation-source` flags
  such a certificate if it has no OCSP or CRL URL. For certificates issued before
  15 March 2026 the limit is 10 days

`--max-lifetime-days` and `--check-mozilla-profiles` now also flag a certificate
that is over the limit by less than a day: 47 days and 12 hours passed
`--max-lifetime-days 47`.

`expiry_alert` can change one day earlier. For a 90-day certificate, `notice` now
starts at 30 days left, not 29. It does not affect the exit code.

### `ssl check --grade` could be too low

With `--deep-introspection`, one cipher suite without forward secrecy was enough
for "no forward secrecy support", which limits the grade to B. The limit now
applies only if the server has no suite with forward secrecy. Many servers that
got a B for this reason can now get an A.

### `ssl check` applied some size limits wrongly

**Grades from `--grade` can go up or down:**

- an RSA key of 1024 to 2047 bits limits the grade to B. It was an F, which the
  SSL Labs guide keeps for keys under 1024 bits. When there is not enough data for
  a grade, for example without `--enumerate-protocol`, such a key now gets no
  grade instead of an F
- DH parameters of 1025 to 2047 bits limit the grade to B. Such a server could
  get an A
- DH parameters of exactly 1024 bits limit the grade to B. It was an F

**`--check-mozilla-profiles` can turn from compliant to not compliant:**

- DH parameters under 2048 bits are now reported for the Intermediate profile
- a curve under 256 bits, such as secp224r1, is now reported for both profiles

The size of DH parameters could not be read from any server, so `dh_params` in the
JSON file had an error instead. It now has `classic_dhe_key_size` and the fields
that go with it. The size also counts in the key exchange score, so
`numerical_score` can change a little for a server with DHE.

These changes do not affect the exit code. A weak RSA key still fails
`success_rate` and `weak_key_rate` as before.

### `--use-defaults` can no longer be combined with your own list

The built-in list was used and yours was ignored without a word, so a CI job
could pass without checking its own targets. These now exit 2 before any
request:

- `--targets` with `--use-defaults`, in `ssl check` and in `http benchmark`,
  `http top`, `http monitoring` and `http load-test`
- `--resolvers` or `--domains` with `--use-defaults`, in `dns benchmark` and
  `dns monitoring`

An empty value counts too: `--targets "$LIST" --use-defaults` with `LIST` unset
exits 2. Remove `--use-defaults` to check your own list.

### `ssl check --threshold` fails when there is nothing to measure

A metric without data was compared as 0, so `deprecated_tls_rate==0`,
`weak_key_rate==0`, `expired_rate==0` or `avg_latency<500` passed for a target
that did not answer. Such a threshold now fails with exit 1 and says that the
metric was not measured. This covers every rate and every timing metric.

It can also fail for a target that did answer:

- `avg_starttls_ms` on a port without STARTTLS
- a certificate rate when the server sent no certificate that could be read
- `weak_key_rate` or `weak_signature_rate` when the key type or the signature
  algorithm is not recognised
- `lifetime_compliant_rate` and `lifetime_fails_next_renewal_rate` for a
  certificate issued before March 2018, which no lifetime limit applies to

For code that imports the module: `HostStats` has a new field,
`unmeasured_metrics`, and `build_ssl_metric_namespace` leaves those metrics out.

### `http load-test --formats ''` means "no exports"

It was refused as an unknown format, so the per-node command in the
multi-machine guide never wrote its `--emit-summary` file. The run now goes
ahead and writes only that file: no results folder and no thresholds CSV.
`--threshold` still decides the exit code, and `--json` still writes its file.

### DNS statistics with no successful query are now empty, not 0

P95, P99, jitter, consistency score and the overall, per-domain,
per-record-type and per-protocol latencies were reported as 0.0 when no query
succeeded. They are now empty in CSV and Excel, null in JSON and `N/A` on screen
and in the PDF. Code that imports `BenchmarkAnalyzer` gets NaN.

A resolver with exactly one successful query now has a consistency score of 100;
it was 0.

### HTTP P95, P99, jitter and consistency are empty, not 0, when nothing responded

They were reported as 0.0. They are now empty in CSV and Excel, null in JSON and
`N/A` on screen and in the PDF. `--threshold` is unchanged: it still fails for
such a target. Code that imports `HTTPAnalyzer` gets NaN.

### `ssl check` rates and timings are empty, not 0, when they were not measured

A target that did not answer was exported with 0.0 for every rate and timing,
which read as 0% weak keys or a 0 ms handshake. They are now empty in CSV and
Excel, null in JSON and `N/A` in the PDF. The handshake chart leaves such a
target out.

The median, P95 and P99 withheld below `--min-samples` are treated the same way.
The summary CSV and the JSON file showed them as 0.0, and that is every run with
the default single handshake.

The summary on screen shows `N/A` instead of 0 for deprecated TLS, weak keys,
expired certificates and hostname mismatches when there was nothing to assess.
The same counts under `overall` in the JSON file are `null` then:
`deprecated_tls_targets`, `weak_key_targets`, `expired_targets` and
`hostname_mismatch_targets`.

In the raw CSV, `negotiable_tls13_cipher_count` and
`post_quantum_group_negotiable` are empty, not 0 and False, when
`--deep-introspection` could not reach the target.

`success_rate` is still 0 for a target that did not answer. Code that imports
`SSLAnalyzer` gets NaN in the fields of `HostStats`.

### `http load-test --emit-summary` writes valid JSON

The standard deviation of a one-second interval with a single request was
written as `NaN`, which is not JSON: strict parsers, such as `JSON.parse` in
JavaScript, refused the whole summary. It is now `null`, on stdout and in the
file. The summary is still one line, and `http merge-load-test` still reads
files written by earlier versions.

### `ssl check --simulate-clients` without the `[crypto]` extra

A healthy target was reported as `tcp_error`, with none of its other results,
when CryptoLyzer was not installed. The target now keeps its real status and
results. `client_simulation.error` in the JSON file says that CryptoLyzer is
missing and how to install it: `pip install 'net-benchmark[crypto]'`. A job that
failed only for this reason now passes, without the simulation having run.

### `ssl check --enumerate-protocol` missed TLS 1.0 and 1.1

With a current OpenSSL, both were reported as not supported for every server,
also for one that accepts them: the probe never offered them. If you relied on
such a result, repeat the check. `--deep-introspection` was not affected.

- **Grades can go down.** With `--grade` and without `--deep-introspection`, a
  server that accepts TLS 1.0 or 1.1 could get an A. It is now at most a B
- **`--check-mozilla-profiles` can turn from compliant to not compliant** for the
  same servers

A version or cipher that could not be tested is no longer reported as not
supported. `supported` is `null` in the JSON file and `error` gives the reason.
This applies when:

- this computer cannot offer it. That is normal for SSLv3, and for the PSK cipher
  suites that some Python builds list
- the target could not be reached, or did not answer
- the server accepted, but this computer ended the handshake, for example because
  of a DH key that is too small

`--grade` and `--check-mozilla-profiles` do not treat such a version as missing.
They name it in `data_gaps` and `not_evaluated`: the grade or the verdict does not
account for it. The CSV column `max_supported_tls_version` is empty when a newer
version could not be tested. A target that could not be reached no longer counts
as compliant with the Intermediate profile; it has no verdict.

For code that imports the module: `supported` in `VersionSupport` and
`CipherSupport` can now be `None`.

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
