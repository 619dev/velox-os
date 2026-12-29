ARG BASE=velox-local:kernel-base-53d4164e
FROM ${BASE}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    bc bison flex libelf-dev libssl-dev clang-19 lld-19 llvm-19 cpio && \
    rm -rf /var/lib/apt/lists/*
