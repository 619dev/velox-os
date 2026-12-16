ARG BASE=debian:trixie-slim
FROM ${BASE}
RUN --mount=type=bind,target=/input \
    cd /input && test "$(ls *.deb | wc -l)" = "$(wc -l < debs.lock)" && sha256sum -c debs.lock --quiet && \
    DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends install /input/*.deb && \
    dpkg --audit && apt-get check
WORKDIR /work
