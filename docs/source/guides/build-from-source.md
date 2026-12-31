# Build from source and mirror internally

For networks where software must be rebuilt inside and served from an internal
mirror. You end up with:

- a wheel that you built from the tagged source
- a folder with every dependency, at the versions in the release SBOM
- your own container image, or a copy of the published one, by digest

This needs **0.6.3 or later**: the pinned versions come from the release SBOM,
which starts there.

## Before you start

On a machine with internet access, on **Linux x86_64 with Python 3.12**, because
that is what the release SBOM describes. For anything else, see
[Another Python version or platform](#other-platforms).

You also need `git`, `gpg`, `jq` and `unzip`. Do every step in one empty folder:

```bash
VERSION=0.6.3
```

First download and check the release files as described in
[Verify a release](verify-release.md), into a folder named `release`, then come
back to the folder above it.

---

## 1. Get the tagged source

```bash
git clone --depth 1 --branch "v${VERSION}" \
  https://github.com/net-benchmark/net-benchmark.git
git -C net-benchmark verify-tag "v${VERSION}"
```

`verify-tag` must print `Good signature` and the fingerprint that you checked in
[Verify a release](verify-release.md). Run it in the same shell, where
`GNUPGHOME` still points to the keyring with `KEYS` in it. It works from 0.6.3 on:
earlier tags are not signed.

---

## 2. Pin the build tools

The published wheel records the setuptools version that built it. Use the same
one:

```bash
SETUPTOOLS=$(unzip -p "release/net_benchmark-${VERSION}-py3-none-any.whl" '*/WHEEL' \
  | sed -n 's/^Generator: setuptools (\(.*\))$/\1/p')
echo "setuptools ${SETUPTOOLS}"

python3.12 -m pip download --only-binary :all: --dest build-tools \
  "setuptools==${SETUPTOOLS}" build wheel
(cd build-tools && sha256sum -- *.whl > SHA256SUMS)
```

The release does not record the versions of `build` and `wheel`. They do not change
the contents of the result. The folder and its `SHA256SUMS` are your pin: keep
both.

---

## 3. Build

Nothing is downloaded in this step:

```bash
python3.12 -m venv build-env
build-env/bin/pip install --no-index --find-links build-tools \
  "setuptools==${SETUPTOOLS}" build wheel
build-env/bin/python -m build --no-isolation --outdir built net-benchmark
```

---

## 4. Compare with the published wheel

**The checksum of your wheel will not match `SHA256SUMS`.** A wheel is a zip file,
and it stores the time of every file in it. Builds that are identical bit for bit
are not a goal of this project. Compare the contents instead:

```bash
mkdir -p compare/published compare/built
unzip -q "release/net_benchmark-${VERSION}-py3-none-any.whl" -d compare/published
unzip -q "built/net_benchmark-${VERSION}-py3-none-any.whl" -d compare/built
diff -r compare/published compare/built && echo "Same contents"
```

It must print `Same contents`. If only `WHEEL` and its line in `RECORD` differ, the
setuptools version was not the same. Any other difference needs an explanation
before you use the wheel.

---

## 5. Download the pinned dependencies

Turn the SBOM into a list of exact versions, then download them together with your
own wheel:

```bash
jq -r '.components[] | .name + "==" + .version' \
  "release/net-benchmark-${VERSION}.cdx.json" > constraints.txt

python3.12 -m pip download --only-binary :all: --dest mirror \
  --constraint constraints.txt \
  "built/net_benchmark-${VERSION}-py3-none-any.whl"
(cd mirror && sha256sum -- *.whl > SHA256SUMS)
```

For extras, add them to the last argument:
`"built/net_benchmark-${VERSION}-py3-none-any.whl[pdf,crypto]"`. The SBOM covers
`pdf`, `websocket`, `lint` and `crypto`. PDF export also needs
[system libraries](#pdf-dependencies) that pip does not install.

The SBOM has no file hashes. `mirror/SHA256SUMS` records what you downloaded, so
that you can check it again after moving it.

**Do this again for every release.** The versions come from that release's own SBOM,
so there is no list to maintain and none to go out of date.

---

## 6. Install without internet access

Copy `mirror` to the closed network, or upload its wheels to your internal package
index. From the folder:

```bash
(cd mirror && sha256sum -c SHA256SUMS)
python3.12 -m venv net-benchmark-env
net-benchmark-env/bin/pip install --no-index --find-links mirror \
  "net-benchmark==${VERSION}"
net-benchmark-env/bin/pip check
net-benchmark-env/bin/net-benchmark --version
```

`--no-index` makes pip fail rather than go to PyPI for something that is missing.

---

(other-platforms)=
## Another Python version or platform

The release SBOM does not describe it, so make a new one there, from the tagged
source:

```bash
python3 -m venv gate-env
gate-env/bin/pip install "packaging>=24.2"
gate-env/bin/python net-benchmark/scripts/licence_gate.py --output-dir licences
```

It writes an SBOM and `LICENCES.md` for that machine, and fails if a licence is not
permitted. Use this SBOM in step 5, and that Python in place of `python3.12`. The
versions are the ones pip picks on that day, so keep the SBOM with your mirror: it
is your pin.

---

## Build your own image

The `Dockerfile` in the repository installs net-benchmark **from PyPI**, not from the
source tree around it. Running it does not give you an image of your own build. Use
this one with the `mirror` folder from step 5. Save it as `Dockerfile.internal`,
next to `mirror`:

```dockerfile
ARG BASE_IMAGE
FROM ${BASE_IMAGE} AS build
ARG NET_BENCHMARK_VERSION
RUN python -m venv --without-pip /opt/venv
RUN --mount=type=bind,source=mirror,target=/mirror \
    pip --python /opt/venv/bin/python install --no-index --no-compile \
        --find-links /mirror "net-benchmark==${NET_BENCHMARK_VERSION}"

FROM ${BASE_IMAGE}
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 MPLCONFIGDIR=/tmp HOME=/tmp
WORKDIR /work
RUN chmod 1777 /work
USER 10001:10001
ENTRYPOINT ["net-benchmark"]
CMD ["--help"]
```

The base image must have the Python version of the `mirror` folder: 3.12 if you used
the release SBOM. Take `python:3.12-slim` from your own registry, by digest:

```bash
docker build --network none -f Dockerfile.internal \
  --build-arg BASE_IMAGE="registry.example.com/python@sha256:<digest>" \
  --build-arg NET_BENCHMARK_VERSION="${VERSION}" \
  -t "registry.example.com/net-benchmark:${VERSION}-internal" .
```

`docker build` warns that `BASE_IMAGE` has no default value. That is intended: there
is no base image that is right for everyone.

This image has no PDF export. For that, add the extra in step 5 and here, and
install the system libraries listed under `final-pdf` in the repository's
`Dockerfile`.

---

(mirror-image)=
## Mirror the published image

If you may use the published image, copy it by digest. The digest is the same in
every registry, so what you verified is what you run.

Verify it and keep the digest:

```bash
IMAGE=joeovo/net-benchmark
DIGEST=$(cosign verify \
  --certificate-identity "https://github.com/net-benchmark/net-benchmark/.github/workflows/docker.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "${IMAGE}:${VERSION}" \
  | jq -r '.[0].critical.image."docker-manifest-digest"')
echo "${DIGEST}"
```

Stop if that prints nothing. Then copy, and compare the digest in your registry:

```bash
docker buildx imagetools create \
  --tag "registry.example.com/net-benchmark:${VERSION}" "${IMAGE}@${DIGEST}"
docker buildx imagetools inspect "registry.example.com/net-benchmark:${VERSION}" \
  --format '{{.Manifest.Digest}}'
```

Both digests must be equal. Use `registry.example.com/net-benchmark@sha256:...` in
your deployments, not the tag.

This copies every architecture, with its SBOM and provenance, but **not the
signature**. You do not need the signature if you verified before copying and
compared the digests. To be able to run `cosign verify` against your own registry,
copy with [oras](https://oras.land) instead:

```bash
oras cp -r "${IMAGE}@${DIGEST}" "registry.example.com/net-benchmark:${VERSION}"
```

`cosign copy` (3.1.5) did not bring the signature along when we tried it.
`cosign verify` still needs Sigstore's root certificates. Without internet access,
write them to a file on a connected machine with
`cosign trusted-root create --with-default-services --out trusted_root.json`, and
add `--trusted-root trusted_root.json` to the `cosign verify` command.
