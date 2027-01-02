# Verify a release

For anyone who has to check net-benchmark before it is allowed in: a security
review, a procurement review, or an internal mirror.

Signed checksums, the release SBOM, `LICENCES.md` and signed images start with
**0.6.3**. Releases up to 0.6.2 do not have them.

| You download | You check | It shows |
|---|---|---|
| Files from the GitHub Release | `SHA256SUMS` and its GPG signature | The maintainer signed exactly these files. The key is never in CI |
| Wheel or sdist from PyPI | The PyPI attestation, or the same `SHA256SUMS` | The file was built and published by this repository's workflow |
| Container image | The cosign signature | The image was published by this repository's workflow, for that version's tag |

None of this says that the code is free of bugs or vulnerabilities. It says where
the files come from and that nobody changed them.

The commands use `VERSION`. Set it once:

```bash
VERSION=0.6.3
```

---

## GitHub Release: checksums and signature

`SHA256SUMS` lists four files: the wheel, the sdist, the SBOM and `LICENCES.md`.
`SHA256SUMS.asc` is a detached GPG signature over `SHA256SUMS`.

Download them, and the public key from the repository:

```bash
mkdir -p release && cd release
BASE="https://github.com/net-benchmark/net-benchmark/releases/download/v${VERSION}"
for f in "net_benchmark-${VERSION}-py3-none-any.whl" \
         "net_benchmark-${VERSION}.tar.gz" \
         "net-benchmark-${VERSION}.cdx.json" \
         LICENCES.md SHA256SUMS SHA256SUMS.asc; do
  curl -fLO "${BASE}/${f}"
done
curl -fLO https://raw.githubusercontent.com/net-benchmark/net-benchmark/main/KEYS
```

Check the signature in an empty keyring, so that only `KEYS` counts:

```bash
export GNUPGHOME="$(mktemp -d)"
gpg --import KEYS
gpg --verify SHA256SUMS.asc SHA256SUMS
```

The result is good when both of these are there:

- `Good signature from "Joseph O. Frank ..."`
- `Primary key fingerprint: B0E6 1625 0F53 D73E DB9A  FFAC ADFB 9505 5EA4 15FD`

`WARNING: This key is not certified with a trusted signature!` is normal: it
means that you have not signed the key yourself. The fingerprint is what you
check. `KEYS` comes from the same place as the release, so compare the
fingerprint with one from somewhere else too, such as
<https://github.com/frankovo.gpg>. Do not take the key from a keyserver.

The key expires on 2028-12-29. If `gpg` says that it has expired, download `KEYS`
again: a renewal changes the date, not the fingerprint.

Then check the files:

```bash
sha256sum -c SHA256SUMS          # Linux
shasum -a 256 -c SHA256SUMS      # macOS
```

Every line must end in `OK`. If you downloaded only some of the files, add
`--ignore-missing`.

Not covered by `SHA256SUMS`: the "Source code" archives that GitHub adds to every
release, and the container images.

The maintainer signs after the files are on PyPI, so the GitHub Release can
appear later than the PyPI version.

---

## PyPI: attestations

The wheel and the sdist on PyPI are the same files as in the GitHub Release, so
`SHA256SUMS` covers them too:

```bash
pip download --no-deps "net-benchmark==${VERSION}"
sha256sum --ignore-missing -c SHA256SUMS
```

PyPI also holds an attestation for each file, which shows that it was published
from this GitHub repository. 0.6.2 has them as well. Check one with PyPI's own
tool:

```bash
pip install pypi-attestations
pypi-attestations verify pypi \
  --repository https://github.com/net-benchmark/net-benchmark \
  "pypi:net_benchmark-${VERSION}-py3-none-any.whl"
```

It prints `OK:` and the file name. `pip install` does not do this check for you.

This contacts Sigstore. Where that is blocked, download the attestation from PyPI
and check a local file:

```bash
WHEEL="net_benchmark-${VERSION}-py3-none-any.whl"
curl -fsS -H "Accept: application/vnd.pypi.integrity.v1+json" \
  -o "${WHEEL}.provenance" \
  "https://pypi.org/integrity/net-benchmark/${VERSION}/${WHEEL}/provenance"
pypi-attestations verify pypi --offline \
  --provenance-file "${WHEEL}.provenance" \
  --repository https://github.com/net-benchmark/net-benchmark \
  "${WHEEL}"
```

---

## Container image: cosign

Needs [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3.

```bash
cosign verify \
  --certificate-identity "https://github.com/net-benchmark/net-benchmark/.github/workflows/docker.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "joeovo/net-benchmark:${VERSION}"
```

The same command works for `joeovo/net-benchmark:${VERSION}-pdf` and for both tags
of `ghcr.io/net-benchmark/net-benchmark`. There is no key to download: the
certificate names the workflow and the tag that signed. Keep both `--certificate`
options exactly as they are. Without them you would accept a signature from
anyone.

- **"no signatures found" right after a release.** Docker Hub can take several
  minutes to list a new signature. Try again later.
- **What the signature covers.** The multi-arch manifest, and through it the image
  of each architecture with its own SBOM and provenance. arm64 is there when its
  build succeeded.
- **Use the digest afterwards.** A tag can move. The output names the digest that
  was checked, as `docker-manifest-digest`. Pull `joeovo/net-benchmark@sha256:...`.
- **Closed networks.** This check needs Sigstore (`tuf-repo-cdn.sigstore.dev`) and
  the registry. If your network blocks them, verify on a connected machine and
  carry the digest over: see [Mirror the image](build-from-source.md#mirror-image).

---

## SBOM and licences

Both are in the GitHub Release and in `SHA256SUMS`:

- `net-benchmark-<version>.cdx.json`: a CycloneDX 1.6 SBOM
- `LICENCES.md`: every package, its version, its licence and what pulled it in

They cover the base install and the extras `pdf`, `websocket`, `lint` and
`crypto`. The release stops before PyPI if a package declares a licence that is
not on the permitted list, which `LICENCES.md` prints. The same check runs on
every pull request to `main`, on each supported Python version.

What they do **not** cover:

- **Other platforms and dates.** They describe Python 3.12 on Linux x86_64 on the
  day of the release. Another Python version, another platform or a later
  `pip install` can bring in other versions.
- **Libraries inside wheels.** The licence is the one each package declares. A
  wheel can contain compiled libraries with other licences. Those are not listed.
- **What pip does not install.** Python itself, and the system libraries that PDF
  export needs.
- **Development and build tools.**
- **The container image.** It runs another Python version on Debian, and has an
  SBOM of its own.
- **Vulnerabilities and file hashes.** The SBOM has neither. Give it to your own
  scanner.

To read the SBOM of the image:

```bash
docker buildx imagetools inspect "joeovo/net-benchmark:${VERSION}" \
  --format '{{json (index .SBOM "linux/amd64").SPDX}}' > image-sbom-amd64.spdx.json
```

To get the same two files for your own Python version and platform, run the script
from the [source tree](build-from-source.md) there. It uses the versions that pip
picks today, not those of the release:

```bash
pip install "packaging>=24.2"
python scripts/licence_gate.py --output-dir licences
```
