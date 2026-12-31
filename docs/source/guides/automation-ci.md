# Automation & CI

## GitHub Actions — DNS

```yaml
# .github/workflows/dns-check.yml
name: DNS Performance Check

on:
  push:
    branches: [main]
  schedule:
    - cron: "0 6 * * *"   # Daily at 06:00 UTC

jobs:
  dns-benchmark:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install net-benchmark
        run: pip install net-benchmark

      - name: Run DNS benchmark
        run: |
          net-benchmark dns benchmark \
            --resolvers "1.1.1.1,8.8.8.8" \
            --domains "api.service.com,database.service.com" \
            --formats csv \
            --quiet

      - name: Upload results
        uses: actions/upload-artifact@v4
        with:
          name: dns-benchmark-results
          path: benchmark_results/
```

## GitHub Actions — HTTP

```yaml
# .github/workflows/http-check.yml
name: HTTP Endpoint Health Check

on:
  push:
    branches: [main]

jobs:
  http-benchmark:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install net-benchmark
        run: pip install net-benchmark

      - name: HTTP endpoint health check
        run: |
          net-benchmark http benchmark \
            --targets "https://api.prod.example.com/health,https://web.prod.example.com" \
            --threshold "success_rate>=99" \
            --threshold "p95_latency<1000" \
            --formats csv \
            --quiet

      - name: Upload results
        uses: actions/upload-artifact@v4
        with:
          name: http-benchmark-results
          path: benchmark_results/
```

---

## Cron jobs — DNS

```bash
# Daily at 02:00
0 2 * * * /usr/local/bin/net-benchmark dns benchmark \
  --use-defaults \
  --formats csv \
  --quiet \
  --output /var/log/net_benchmark/daily_$(date +\%Y\%m\%d)

# Every 6 hours
0 */6 * * * /usr/local/bin/net-benchmark dns benchmark \
  --use-defaults \
  --formats csv \
  --quiet \
  --output /var/log/net_benchmark/$(date +\%Y\%m\%d_\%H)

# Monthly management report (1st of the month)
0 0 1 * * /usr/local/bin/net-benchmark dns benchmark \
  --use-defaults \
  --formats excel,pdf \
  --domain-stats \
  --error-breakdown \
  --output /var/reports/dns/$(date +\%Y\%m)
```

## Cron jobs — HTTP

```bash
# Hourly HTTP health check
0 * * * * /usr/local/bin/net-benchmark http benchmark \
  --targets targets.txt \
  --threshold "success_rate>=99" --threshold "p95_latency<1000" \
  --formats csv --quiet \
  --output /var/reports/http/$(date +\%Y\%m\%d_\%H)
```

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The command ran to the end and no `--threshold` failed. **It does not mean that the targets answered** |
| `1` | A `--threshold` failed, or the command stopped on an unexpected error |
| `2` | The command itself is wrong: an unknown option, a bad value, or something required is missing |

What that means for each command:

| Command | Exits `0` even if | Exits `1` if |
|---|---|---|
| `dns benchmark`, `dns top`, `dns compare` | every query failed | unexpected error only |
| `dns monitoring` | it raised alerts | unexpected error only |
| `dns list-defaults`, `list-resolvers`, `list-domains`, `list-categories`, `generate-config` | — | unexpected error only |
| `http benchmark`, `http load-test` | every request failed, when there is no `--threshold` | a `--threshold` failed for at least one target |
| `http top`, `http compare` | every request failed | unexpected error only |
| `http monitoring` | it raised alerts | unexpected error only |
| `http merge-load-test` | the merged runs had failures, when there is no `--threshold` | a `--threshold` failed for at least one target |
| `ssl check` | no target answered, or a certificate has expired, when there is no `--threshold` | a `--threshold` failed for at least one target |

Two cases of `2` and `1` that are easy to mix up:

- `http merge-load-test` also exits `2` when a file cannot be read, or when the
  files do not belong to the same run.
- An `--output` folder that cannot be created is `2` in `dns`, and `1` in `http` and
  `ssl`.

**`dns` has no `--threshold` yet.** Every `dns` command exits `0` even if every query
fails, so it cannot fail a CI job for you. Check the exported CSV or JSON in your own
script.

**`--threshold` is the gate.** `http benchmark`, `http load-test`,
`http merge-load-test` and `ssl check` have it. Each target is judged on its own, and
one failure is enough for `1`. A metric that could not be measured also fails:
`p95_latency<500` exits `1` for a target that never answers.

```bash
net-benchmark http benchmark \
  --targets "https://api.myapp.com/health" \
  --threshold "success_rate>=99" \
  --threshold "p95_latency<1000" \
  --quiet \
  --formats csv
```

These do **not** change the exit code:

- **`--assert`** in `http benchmark`. The result goes into the raw CSV and the JSON
  file, not on the screen.
- **The policy options of `ssl check`** when used alone, such as `--expected-issuer` or
  `--min-days-remaining`. They only mark the target as non-compliant in the results. To
  fail a job, add `--threshold 'success_rate>=100'`:

  ```bash
  net-benchmark ssl check --targets example.com --expected-issuer Nobody
  echo $?   # 0

  net-benchmark ssl check --targets example.com --expected-issuer Nobody \
    --threshold 'success_rate>=100'
  echo $?   # 1
  ```

  For `ssl check`, `success_rate` is the share of compliant results. It also fails on
  what is checked without any option: an expired certificate, a wrong host name, a weak
  key or signature, or TLS 1.1 and older. `--require-valid-chain` needs `--verify-chain`.
  `--check-revocation` does not fail a target when the revocation list cannot be
  reached.
- **A PDF that cannot be written**, for example without the `pdf` extra. You see a
  message and the run goes on.
- **Ctrl-C** (SIGINT). An interrupted run exits `0`, even with a `--threshold`: it
  stops before the thresholds are checked. Only `http top` exits `1`.

---

## Running in Docker

net-benchmark ships as a container image, built from the published PyPI
release (so the image always matches what `pip install net-benchmark`
gives everyone else):

```bash
docker pull joeovo/net-benchmark:latest
```

A `-pdf` variant carries weasyprint's runtime libraries for `--formats
pdf`; the default tag doesn't, to stay small for pipelines that only need
csv/excel:

```bash
docker pull joeovo/net-benchmark:latest-pdf
```

Mount a directory for target lists in and results out, and use the exit
code as the gate — this is the whole point of running it in a pipeline:

```bash
docker run --rm \
  -v "$(pwd)/ci-data:/work" \
  joeovo/net-benchmark:latest \
  http benchmark \
  --targets /work/targets.txt \
  --threshold "success_rate>=99" \
  --threshold "p95_latency<1000" \
  --formats csv \
  --output /work/results \
  --quiet
echo "exit code: $?"
```

The image runs as a non-root user by default; `/work` is world-writable
so a bind mount works regardless of which UID your CI runner uses —
you don't need `--user` unless your own security policy requires it.

### GitHub Actions

```yaml
- name: Run benchmark and gate on thresholds
  run: |
    docker run --rm \
      -v "${{ github.workspace }}/ci-data:/work" \
      joeovo/net-benchmark:latest \
      http benchmark \
      --targets /work/targets.txt \
      --threshold "success_rate>=99" \
      --threshold "p95_latency<1000" \
      --formats csv \
      --output /work/results \
      --quiet
```

The step fails the job automatically if any threshold fails — no `|| exit
1` needed, `docker run` already surfaces the container's real exit code.

### GitLab CI

```yaml
benchmark:
  image: joeovo/net-benchmark:latest
  script:
    - net-benchmark http benchmark
        --targets targets.txt
        --threshold "success_rate>=99"
        --threshold "p95_latency<1000"
        --formats csv
        --output results
        --quiet
```

No `docker run` wrapper needed here — GitLab CI runs the image directly
as the job's own container, so the job fails exactly when net-benchmark
does.

### Kubernetes

net-benchmark isn't a server — there's no Deployment or Service here, just
a `Job` for one-shot gated runs and a `CronJob` for recurring ones,
manifests at `k8s/job.yaml` and `k8s/cronjob.yaml` in the repo. Both run
as non-root (uid 10001, matching the image's default) with a read-only
root filesystem; `/tmp` and `/work` are explicit `emptyDir` mounts so that
stays true without the container needing to write anywhere else.

Use the Job as an in-cluster deploy gate:

```bash
kubectl apply -f k8s/job.yaml
kubectl wait --for=condition=complete --timeout=300s job/net-benchmark-run
```

A failed `--threshold` makes the container exit non-zero, which
Kubernetes surfaces as the Job failing — `kubectl wait` above returns
non-zero too, so it composes directly into a pipeline the same way the
Docker exit code does.

The CronJob example intentionally has no `--threshold` — it's for
ongoing monitoring, not a pass/fail gate, so unlike the Job it won't fail
loudly on a bad run by default. Add `--threshold` flags to it the same
way as the Job if you want scheduled runs to also alert on regression
rather than just log to `/work/results`, which is `emptyDir` and gone
once the pod is cleaned up — mount a PVC there instead, or add a step
that ships results externally, if you want history.

