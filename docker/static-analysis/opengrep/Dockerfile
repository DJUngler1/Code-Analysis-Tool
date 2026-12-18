# OpenGrep image (step 3): the OpenGrep binary and the rule sets that are active
# in [opengrep] of code-analysis.toml, so a scan needs no network. Rule sets that
# are only defined are not downloaded; activating one needs a rebuild.
# Build context is the repository root (see docker/docker-compose.yml).
# Definition: docs/staticAnalysis/README.md

# Only the [opengrep] section of the configuration file: changes to other
# sections ([tests], [llm]) must not invalidate the rule set layers below.
FROM python:3.13.18-slim AS config
COPY code-analysis.toml /tmp/code-analysis.toml
RUN python3 -c 'import json, tomllib; \
data = tomllib.load(open("/tmp/code-analysis.toml", "rb")); \
json.dump(data.get("opengrep", {}), open("/tmp/opengrep.json", "w"), indent=2, sort_keys=True)'

FROM python:3.13.18-slim

# The checksums below belong to this version (digests of the GitHub release assets).
ARG OPENGREP_VERSION=2.2.0
# Set by BuildKit: amd64 or arm64.
ARG TARGETARCH

# git: OpenGrep scans the files git knows (`git ls-files`) and the build step
# fetches the rule sets. safe.directory: mounted projects belong to the host
# user, which git would reject as "dubious ownership".
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory '*'

# Self-contained release binary (no Python needed at run time).
RUN case "${TARGETARCH}" in \
        amd64) asset=opengrep_linux_x86; sha256=c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74 ;; \
        arm64) asset=opengrep_linux_aarch64; sha256=135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca ;; \
        *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o /usr/local/bin/opengrep \
        "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/${asset}" \
    && echo "${sha256}  /usr/local/bin/opengrep" | sha256sum -c - \
    && chmod 755 /usr/local/bin/opengrep

# OpenGrep 2.x has its default ignore list built in (src/targeting/Semgrepignore.ml).
# The scheduler names an ignore file that no project has
# (--semgrepignore-filename), so the project's .semgrepignore, which would
# replace that list, is not read and the built-in list applies.
RUN mkdir -p /opt/code-analysis/opengrep

# The binary unpacks itself below $HOME on its first start (about 250 MB);
# every RUN that starts it removes that copy again, so it stays out of the image.
ENV HOME=/tmp/home
RUN mkdir -p /tmp/home \
    && printf 'opengrep\t%s\n' "$(opengrep --version)" > /opt/code-analysis/versions.tsv \
    && rm -rf /tmp/home

# Active rule sets: fetched at the pinned commits and loaded once by OpenGrep,
# which fails the build if it rejects a rule. Last, so that a change of the
# [opengrep] section only repeats this step.
COPY --from=config /tmp/opengrep.json /opt/code-analysis/opengrep/
COPY docker/static-analysis/opengrep/fetch_rulesets.py /opt/code-analysis/opengrep/

# Caches created while building belong to root, but the containers run as the
# host user: start every run with an empty, writable /tmp.
RUN mkdir -p /tmp/home \
    && python3 /opt/code-analysis/opengrep/fetch_rulesets.py \
        /opt/code-analysis/opengrep/opengrep.json /opt/code-analysis/opengrep \
    && chmod -R a+rX /opt/code-analysis \
    && find /tmp -mindepth 1 -maxdepth 1 -exec rm -rf {} + \
    && mkdir -m 1777 /tmp/home
