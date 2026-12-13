FROM python:3.15-slim-trixie@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS base

FROM base AS builder
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
RUN python -m pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM base
# Debian backports tracks Suricata 8 on trixie.
RUN echo 'deb https://deb.debian.org/debian trixie-backports main' > /etc/apt/sources.list.d/backports.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends suricata/trixie-backports \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /wheels/ /wheels/
RUN python -m pip install --no-cache-dir --no-index --no-deps /wheels/cipherbridge-*.whl \
    && rm -rf /wheels

USER 65532:65532
WORKDIR /tmp
ENTRYPOINT ["cipherbridge"]
CMD ["--help"]
