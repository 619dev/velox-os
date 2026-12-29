FROM velox-local:kernel-lab-cfe37658
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    pahole openssl kmod libarchive-tools lz4 rsync python3-pyelftools && \
    rm -rf /var/lib/apt/lists/*
