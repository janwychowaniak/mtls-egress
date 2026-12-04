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
# Each control's main must hold its instruction: the build stops otherwise.
RUN for c in popcnt:POPCNT:popcnt cx16:CX16:cmpxchg16b lahf:LAHF:lahf sse3:SSE3:haddpd; do \
        name=${c%%:*}; rest=${c#*:}; macro=${rest%%:*}; insn=${rest#*:}; \
        bin=/usr/local/bin/control-$name; \
        gcc -O2 -static -D"$macro" -o "$bin" /src/controls.c || exit 1; \
        objdump -d --disassemble=main "$bin" > /tmp/main.s || exit 1; \
        if ! grep -qw "$insn" /tmp/main.s; then echo "control-$name: no $insn in main" >&2; exit 1; fi; \
    done
