# Host-agnostic, rootless container for GrapheneOS Security Preview (*01) OTA repacking.
# Build: podman build -t localhost/mr-android-repack:v1 -f Containerfile .
FROM docker.io/library/debian:trixie-slim@sha256:110eb7328fd5fe79e6ffe98b9049db1d444f645f6978f5b3575aefdf998d4dea

ARG AVBROOT_VERSION=3.41.1
ARG EROFS_UTILS_TAG=v1.9.4
ARG EROFS_UTILS_COMMIT=f36cadb5c563995ab3aa8572a60ed6b721b9557d

ENV DEBIAN_FRONTEND=noninteractive \
    LC_ALL=C.UTF-8 \
    TZ=UTC

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        unzip \
        openssh-client \
        openssl \
        python3 \
        python3-cryptography \
        build-essential \
        autoconf \
        automake \
        libtool \
        pkg-config \
        liblz4-dev \
        libzstd-dev \
        liblzma-dev \
        uuid-dev \
        libssl-dev \
        zlib1g-dev \
        e2fsprogs \
        libext2fs-dev \
        aapt \
        apksigner \
        zipalign \
        age \
        opensc \
        yubico-piv-tool \
        ykcs11 \
        softhsm2 \
    && rm -rf /var/lib/apt/lists/*

# 1. Download and cryptographically verify avbroot against chenxiaolong's pinned SSH keys.
COPY pinned/chenxiaolong_trusted_keys /tmp/chenxiaolong_trusted_keys
RUN set -euo pipefail \
    && curl -fsSL -o /tmp/avbroot.zip \
        "https://github.com/chenxiaolong/avbroot/releases/download/v${AVBROOT_VERSION}/avbroot-${AVBROOT_VERSION}-x86_64-unknown-linux-gnu.zip" \
    && curl -fsSL -o /tmp/avbroot.zip.sig \
        "https://github.com/chenxiaolong/avbroot/releases/download/v${AVBROOT_VERSION}/avbroot-${AVBROOT_VERSION}-x86_64-unknown-linux-gnu.zip.sig" \
    && ssh-keygen -Y verify -f /tmp/chenxiaolong_trusted_keys -I chenxiaolong -n file -s /tmp/avbroot.zip.sig < /tmp/avbroot.zip \
    && unzip -q /tmp/avbroot.zip -d /usr/local/bin \
    && chmod 0755 /usr/local/bin/avbroot \
    && rm -f /tmp/avbroot.zip /tmp/avbroot.zip.sig /tmp/chenxiaolong_trusted_keys \
    && avbroot --version

# 1b. Download and verify official Android Build-Tools 37.0.0 (aapt2, apksigner, zipalign for Android 17).
ARG BUILD_TOOLS_URL="https://dl.google.com/android/repository/build-tools_r37_linux.zip"
ARG BUILD_TOOLS_SHA1="70954e99f4c3d9d46ee70fa32624672fe7cd6ebe"
RUN set -euo pipefail \
    && curl -fsSL -o /tmp/bt.zip "${BUILD_TOOLS_URL}" \
    && echo "${BUILD_TOOLS_SHA1}  /tmp/bt.zip" | sha1sum -c - \
    && unzip -q /tmp/bt.zip -d /opt/android-build-tools \
    && BT_DIR=$(find /opt/android-build-tools -maxdepth 1 -mindepth 1 -type d | head -n 1) \
    && ln -sf "${BT_DIR}/aapt2" /usr/local/bin/aapt2 \
    && ln -sf "${BT_DIR}/zipalign" /usr/local/bin/zipalign \
    && ln -sf "${BT_DIR}/apksigner" /usr/local/bin/apksigner \
    && rm -f /tmp/bt.zip \
    && aapt2 version

# 2. Build pinned erofs-utils from source + erofs-pax-repack (EROFS) + ext4-manifest (ext4).
COPY tools/erofs-pax-repack/erofs_pax_repack.c /tmp/erofs_pax_repack.c
COPY tools/erofs-pax-repack/ext4_manifest.c /tmp/ext4_manifest.c
RUN set -euo pipefail \
    && gcc -O2 -Wall /tmp/ext4_manifest.c -o /usr/local/bin/ext4-manifest -lext2fs -luuid -lcrypto \
    && rm -f /tmp/ext4_manifest.c \
    && test -x /usr/local/bin/ext4-manifest \
    && git clone --depth 1 --branch "${EROFS_UTILS_TAG}" https://github.com/erofs/erofs-utils.git /tmp/erofs-utils \
    && cd /tmp/erofs-utils \
    && test "$(git rev-parse HEAD)" = "${EROFS_UTILS_COMMIT}" \
    && ./autogen.sh \
    && ./configure --prefix=/usr/local --enable-lz4 --enable-lzma --with-libzstd --with-openssl \
    && make -j"$(nproc)" \
    && make install \
    && cp /tmp/erofs_pax_repack.c /tmp/erofs-utils/fsck/erofs_pax_repack.c \
    && gcc -O2 -Wall -DHAVE_CONFIG_H -I/tmp/erofs-utils/include -I/tmp/erofs-utils \
        -c /tmp/erofs-utils/fsck/erofs_pax_repack.c -o /tmp/erofs-utils/fsck/erofs_pax_repack.o \
    && /tmp/erofs-utils/libtool --tag=CC --mode=link gcc -O2 \
        /tmp/erofs-utils/fsck/erofs_pax_repack.o \
        /tmp/erofs-utils/lib/liberofs.la \
        -o /usr/local/bin/erofs-pax-repack \
        -lcrypto -lpthread \
    && rm -rf /tmp/erofs-utils /tmp/erofs_pax_repack.c \
    && mkfs.erofs --version \
    && test -x /usr/local/bin/erofs-pax-repack

WORKDIR /work
ENTRYPOINT ["/bin/bash"]
