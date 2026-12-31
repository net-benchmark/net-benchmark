# net-benchmark

fast, extensible network benchmarking — dns, http, ssl, and distributed load testing
from a single cli.

[![PyPI version](https://badge.fury.io/py/net-benchmark.svg)](https://pypi.org/project/net-benchmark)
[![Python](https://img.shields.io/pypi/pyversions/net-benchmark.svg)](https://pypi.org/project/net-benchmark)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://github.com/net-benchmark/net-benchmark/actions/workflows/test.yml/badge.svg)](https://github.com/net-benchmark/net-benchmark/actions/workflows/test.yml)
[![Docker](https://github.com/net-benchmark/net-benchmark/actions/workflows/docker.yml/badge.svg)](https://github.com/net-benchmark/net-benchmark/actions/workflows/docker.yml)
[![Downloads](https://pepy.tech/badge/net-benchmark)](https://pepy.tech/project/net-benchmark)
[![Docker Pulls](https://img.shields.io/docker/pulls/joeovo/net-benchmark.svg)](https://hub.docker.com/r/joeovo/net-benchmark)
[![Docker Image Version](https://img.shields.io/docker/v/joeovo/net-benchmark/latest.svg)](https://hub.docker.com/r/joeovo/net-benchmark)
[![Docs](https://readthedocs.org/projects/net-benchmark/badge/?version=latest)](https://net-benchmark.readthedocs.io/en/latest/)
[![Discussions](https://img.shields.io/github/discussions/net-benchmark/net-benchmark)](https://github.com/net-benchmark/net-benchmark/discussions)
[![PyPI - Wheel](https://img.shields.io/pypi/wheel/net-benchmark)](https://pypi.org/project/net-benchmark)
[![GitHub Stars](https://img.shields.io/github/stars/net-benchmark/net-benchmark?style=social)](https://github.com/net-benchmark/net-benchmark/stargazers)

```bash
pip install net-benchmark
pip install net-benchmark[pdf]   # with pdf export
```

Also available as a container image — no local Python needed:

```bash
docker run --rm joeovo/net-benchmark:latest http benchmark --use-defaults --formats csv,excel
```

`joeovo/net-benchmark` on Docker Hub, `ghcr.io/net-benchmark/net-benchmark` on GHCR. Full guide: [Running in Docker](https://net-benchmark.readthedocs.io/en/latest/guides/docker.html).

Or via Homebrew:

```bash
brew tap net-benchmark/net-benchmark
brew install net-benchmark
```

> successor to [dns-benchmark-tool](https://github.com/net-benchmark/dns-benchmark-tool) — fully backward compatible.
> `dns-benchmark` command still works as an alias.

---

## tools

<details>
<summary><strong>dns benchmark</strong> — resolver performance, dnssec, doh/dot</summary>

```bash
net-benchmark dns benchmark --use-defaults
net-benchmark dns benchmark --use-defaults --doh
net-benchmark dns benchmark --use-defaults --dot --dnssec-validate
net-benchmark dns compare Cloudflare Google Quad9 --dnssec-validate
net-benchmark dns monitoring --use-defaults --interval 30
```

| flag | description | default |
|---|---|---|
| `--use-defaults` | built-in resolvers and sample domains | — |
| `--resolvers` | name, ip, or file | — |
| `--domains` | comma-separated or file | — |
| `--iterations` | queries per resolver | `1` |
| `--doh` | dns-over-https | `false` |
| `--doh-url` | comma-separated urls, one per resolver | — |
| `--dot` | dns-over-tls | `false` |
| `--dnssec-validate` | fail if ad flag absent | `false` |
| `--formats` | csv, excel, pdf | `csv,excel,pdf` |

full documentation: [DNS Benchmark guide](https://net-benchmark.readthedocs.io/en/latest/guides/dns-benchmark.html)

</details>

<details>
<summary><strong>http benchmark</strong> — latency, ttfb, security headers, tls certs</summary>

```bash
net-benchmark http benchmark --use-defaults
net-benchmark http benchmark --use-defaults --iterations 5
net-benchmark http benchmark --targets "https://api.example.com" --method POST --body '{}'
net-benchmark http compare api.example.com api2.example.com --iterations 3
net-benchmark http top --use-defaults --limit 5
net-benchmark http monitoring --use-defaults --interval 30
```

| flag | description | default |
|---|---|---|
| `--use-defaults` | built-in target urls | — |
| `--targets` | comma-separated urls or file | — |
| `--method` | http verb (get, post, etc.) | `get` |
| `--headers` | `"key:value,key2:value2"` | — |
| `--body` | inline request body (e.g. json) | — |
| `--body-file` | path to body file | — |
| `--auth` | `basic:user:pass` or `bearer:token` | — |
| `--cert` / `--cert-key` | mtls client certificate | — |
| `--proxy` | proxy url | — |
| `--assert` | repeatable: `status=200`, `body_contains=ok`, `max_latency=500`, etc. | — |
| `--iterations` | requests per target | `1` |
| `--no-http2` | force http/1.1 | `false` |
| `--no-verify-ssl` | skip tls verification | `false` |
| `--formats` | csv, excel, pdf (json: use `--json`) | `csv,excel,pdf` |

full documentation: [HTTP Benchmark guide](https://net-benchmark.readthedocs.io/en/latest/guides/http-benchmark.html)

</details>

<details>
<summary><strong>http load test</strong> — sustained traffic, thresholds, distributed workers</summary>

```bash
net-benchmark http load-test -t https://api.example.com/health --mode throughput --duration 30
net-benchmark http load-test -t https://api.example.com --mode sustained --rps 150 --duration 300
net-benchmark http load-test -t https://api.example.com --mode ramp-up --ramp-concurrency 500
net-benchmark http load-test -t https://api.example.com --threshold 'p95_latency<500' --threshold 'dropped_rate<1'
net-benchmark http load-test -t https://api.example.com --workers 4 --emit-summary node-a.json
net-benchmark http merge-load-test ./nodes/*.json -o ./merged
```

| flag | description | default |
|---|---|---|
| `--targets` / `-t` | comma-separated urls or file | — |
| `--mode` | `throughput`, `sustained`, `ramp-up` | `throughput` |
| `--duration` | seconds (throughput/sustained) | `10` |
| `--rps` | target requests/sec — required for `sustained` | — |
| `--max-concurrency` | max in-flight requests (throughput) | `200` |
| `--ramp-concurrency` | peak concurrency to ramp to | `200` |
| `--max-total-rps` | safety ceiling on aggregate rps during ramp-up | `ramp-concurrency × 50` |
| `--expected-status` | codes treated as expected, e.g. `200-299,401` | — |
| `--threshold` | repeatable pass/fail, e.g. `p95_latency<500` | — |
| `--workers` | generate load from n processes on this machine | `1` |
| `--target-distribution` | `replicate` (every worker hits every target) or `shard` | `replicate` |
| `--start-at` / `--start-delay` | synchronised start across machines | — |
| `--warmup` | requests per target before the start barrier | `0` |
| `--emit-summary` | write this run's summaries as json, for merging | — |
| `--region` | label for where this generator runs, e.g. `hel1` | — |
| `--live` | print each interval as it completes | `false` |
| `--formats` | csv, excel, pdf, json | `csv,excel` |

since **0.5.2**, load can be generated from several parallel workers — separate processes
on one machine, or separate machines entirely — with a synchronised start and a
statistically correct merge. `merge-load-test` recomputes `p95_latency` and `p99_latency`
from the merged latency histogram rather than averaging per-worker percentiles;
`std_latency`, `jitter`, `consistency_score` and the phase p95s do not survive a merge and
are rejected as unknown metrics, so evaluate those per worker.

full documentation: [http load testing](https://net-benchmark.readthedocs.io/en/latest/guides/http-load-test.html)

</details>

<details>
<summary><strong>ssl check</strong> — TLS handshake, certificate, and policy audit</summary>

```bash
# certificate expiry, weak keys/signatures, deprecated TLS, all flagged by default
net-benchmark ssl check --targets "example.com,api.example.com"

# chain of trust, revocation, protocol/cipher enumeration, CT transparency, grading
net-benchmark ssl check --targets example.com \
  --verify-chain --check-revocation --enumerate-protocol --grade

# CI gate: fail the build on an expiring certificate
net-benchmark ssl check --targets ./targets.txt --threshold 'cert_expiry_days>30'

# mail server STARTTLS on a non-standard port
net-benchmark ssl check --targets mail.example.com:2525 --starttls smtp
```

Opt-in checks add: chain-of-trust validation and OCSP/CRL revocation,
protocol/cipher enumeration, Certificate Transparency, CA/Browser Forum
linting (`pip install net-benchmark[lint]`), deep handshake introspection
including post-quantum groups (`pip install net-benchmark[crypto]`),
grading against the published SSL Labs and Server Side TLS rubrics, JARM
fingerprinting, and more. Full documentation: [SSL Check guide](https://net-benchmark.readthedocs.io/en/latest/guides/ssl-check.html)

</details>

---

## export formats

| format | flag | notes |
|---|---|---|
| csv | `--formats csv` | raw results + summary |
| excel | `--formats excel` | charts, dnssec sheet, colour coding |
| pdf | `--formats pdf` | requires `pip install net-benchmark[pdf]` |
| json | `--json` | full payload including protocol stats; per-worker summaries and latency histogram on merged runs |

---

## verify a release

from 0.6.3 on, every release has signed checksums, an sbom, a list of all dependency
licences, and signed container images.

- [verify a release](https://net-benchmark.readthedocs.io/en/latest/guides/verify-release.html): the checks for a security or procurement review
- [build from source and mirror internally](https://net-benchmark.readthedocs.io/en/latest/guides/build-from-source.html): for networks that do not install from pypi or docker hub

---

## links

- documentation: [net-benchmark](https://net-benchmark.readthedocs.io/en/latest/)
- repository: [github.com/net-benchmark/net-benchmark](https://github.com/net-benchmark/net-benchmark)
- discussions: [GitHub Discussions](https://github.com/net-benchmark/net-benchmark/discussions)
- issues: [github.com/net-benchmark/net-benchmark/issues](https://github.com/net-benchmark/net-benchmark/issues)
- changelog: [github.com/net-benchmark/net-benchmark/blob/main/CHANGELOG.md](https://github.com/net-benchmark/net-benchmark/blob/main/CHANGELOG.md)
- powered by [buildtools.net](https://buildtools.net)

---

## license

mit © [frankovo](https://github.com/frankovo)