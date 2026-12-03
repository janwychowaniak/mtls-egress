# The helper of the baseline checks (tests/test_baseline.py, the CI job baseline):
# QEMU user mode, which runs the image's binaries on an x86-64 baseline (v1)
# CPU model, and control programs that each execute one instruction beyond v1.
# The controls are static, so they need nothing from the image's root.
ARG BASE=docker.io/library/ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
FROM ${BASE}
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends qemu-user gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
COPY controls.c /src/controls.c
RUN gcc -O2 -static -mpopcnt -DPOPCNT -o /usr/local/bin/control-popcnt /src/controls.c \
    && gcc -O2 -static -mcx16 -DCX16 -o /usr/local/bin/control-cx16 /src/controls.c \
    && gcc -O2 -static -DLAHF -o /usr/local/bin/control-lahf /src/controls.c
