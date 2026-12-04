"""The image's binaries on an x86-64 baseline (v1) CPU: the CI job baseline (SPEC §11.1).

Skipped unless MTLS_EGRESS_BASELINE=1. Each binary runs directly under QEMU user
mode, in a helper container (tests/baseline/) on the tests' network, with the
image's own root as the library prefix, so that the host's libraries cannot mix
in. Directly, because a child of an emulated program runs natively: emulating a
script proves nothing about the programs it starts. Three layers: every ELF
executable of the image starts; each busybox applet the scripts use runs on test
input; and the image does a tunnel's work against the fake upstream, which runs
natively. Controls that use POPCNT, CMPXCHG16B, LAHF and SSE3's HADDPD must die
with SIGILL on the model. QEMU 8.2 refuses there every instruction that x86-64-v2
adds but SSE3's x87 FISTTP, measured: SSE3's SIMD instructions, SSSE3, SSE4.1,
SSE4.2, POPCNT, CMPXCHG16B, and LAHF in 64-bit mode.
"""
import hashlib
import os
import struct
import subprocess
from datetime import datetime, timezone

import pytest

from conftest import HERE, KEEP, PROXY_HOST, RUN, docker, unique, write_file

pytestmark = pytest.mark.skipif(not os.environ.get("MTLS_EGRESS_BASELINE"),
                                reason="the CI job baseline: MTLS_EGRESS_BASELINE=1")

# x86-64 v1: QEMU's qemu64 model without what it has beyond v1.
CPU = "qemu64,-sse3,-cx16,-lahf-lm,-svm"
HELPER = f"mtls-egress-test-baseline:{'keep' if KEEP else RUN}"
# QEMU ends with 128 + N when the program dies by signal N, as a shell reports it.
DEATHS = range(129, 160)
PRELUDE = f"""set -u
cp /etc/resolv.conf /img/etc/resolv.conf   # the image's libc resolves through the helper's DNS
q() {{ prog=$1; shift; qemu-x86_64 -cpu {CPU} -L /img "/img$prog" "$@"; }}
"""


@pytest.fixture(scope="module")
def helper():
    docker("build", "-t", HELPER, HERE / "baseline", timeout=900, env={**os.environ, "DOCKER_BUILDKIT": "0"})
    yield HELPER
    if not KEEP:
        docker("rmi", HELPER, check=False)


@pytest.fixture(scope="module")
def image_root(image, tmp_path_factory):
    """The image's file system, as the library prefix of the emulated binaries."""
    root = tmp_path_factory.mktemp("image-root")
    name = unique("export")
    docker("create", "--name", name, image)
    try:
        export = subprocess.Popen(["docker", "export", name], stdout=subprocess.PIPE)
        subprocess.run(["tar", "-x", "-C", str(root), "--exclude=dev/*"], stdin=export.stdout, check=True)
        assert export.wait() == 0
    finally:
        docker("rm", name, check=False)
    return root


def emulate(helper, root, network, script, work=None):
    args = ["run", "--rm", "--name", unique("baseline"), "--network", network, "-v", f"{root}:/img"]
    if work is not None:
        args += ["-v", f"{work}:/work:ro"]
    return docker(*args, helper, "bash", "-c", PRELUDE + script, check=False, timeout=900)


def executables(root):
    """Every ELF file of the image with a program interpreter, and the interpreters they name."""
    found, interpreters = set(), set()
    for d, _, files in os.walk(root):
        for f in files:
            path = os.path.join(d, f)
            if os.path.islink(path) or not os.access(path, os.X_OK):
                continue
            with open(path, "rb") as fh:
                head = fh.read(64)
                if head[:4] != b"\x7fELF" or head[4] != 2:
                    continue
                phoff, = struct.unpack_from("<Q", head, 32)
                phentsize, phnum = struct.unpack_from("<HH", head, 54)
                fh.seek(phoff)
                table = fh.read(phentsize * phnum)
                for i in range(phnum):
                    p_type, _, p_offset = struct.unpack_from("<IIQ", table, i * phentsize)
                    if p_type == 3:  # PT_INTERP
                        p_filesz, = struct.unpack_from("<Q", table, i * phentsize + 32)
                        fh.seek(p_offset)
                        interpreters.add(fh.read(p_filesz).rstrip(b"\0").decode())
                        found.add("/" + os.path.relpath(path, root))
    return sorted(found | interpreters)


def test_baseline_every_executable_starts(helper, image_root, network):
    programs = executables(image_root)
    assert "/usr/bin/stunnel" in programs and "/bin/busybox" in programs, programs
    script = "\n".join(
        f"timeout 20 qemu-x86_64 -cpu {CPU} -L /img /img{p} </dev/null >/dev/null 2>&1; echo \"{p} $?\""
        for p in programs)
    result = emulate(helper, image_root, network, script)
    codes = dict(line.rsplit(" ", 1) for line in result.stdout.splitlines())
    assert sorted(codes) == programs, result.stdout + result.stderr
    # An ordinary exit code passes, and so does the timeout's 124; only a death by a signal fails.
    assert not {p: c for p, c in codes.items() if int(c) in DEATHS}, codes


def test_baseline_the_busybox_applets_of_the_scripts(helper, image_root, network, start_proxy):
    start_proxy()
    epoch = int(datetime(2027, 3, 1, 12, tzinfo=timezone.utc).timestamp())
    cases = [  # (applet and arguments, standard input, expected output)
        ("sed -n s/^a=//p", "a=1\nb=2\n", "1"),
        ("awk -F= '$1 == \"b\" { print $2 }'", "a=1\nb=2\n", "2"),
        ("grep -c -x b=2", "a=1\nb=2\n", "1"),
        ("head -n 1", "a=1\nb=2\n", "a=1"),
        ("cat", "a=1\n", "a=1"),
        ("sort -t . -k 1,1n -k 2,2n", "10.0\n9.1\n", "9.1\n10.0"),
        ("tr -d '\\r'", "x\r\n", "x"),
        ("date -u -D %Y-%m-%dT%H:%M:%SZ -d 2027-03-01T12:00:00Z +%s", "", str(epoch)),
        ("sha256sum", "abc", hashlib.sha256(b"abc").hexdigest() + "  -"),
        ("id -u", "", "0"),
        ("stat -c %a /tmp/f", "", "640"),
        ("sleep 0.1", "", ""),
        ("timeout 1 cat", "", ""),
        (f"nc -z -w 5 {PROXY_HOST} 8443", "", ""),
        ("sh -c 'printf \"%s\\n\" $((1 + 2)); [ 3 -eq 3 ] && kill -0 $$ && echo ok'", "", "3\nok"),
    ]
    script = "touch /tmp/f; chmod 640 /tmp/f\n" + "\n".join(
        f"printf %s {_quote(stdin)} | q /bin/busybox {applet} >/tmp/out 2>/tmp/err; "
        f"echo \"@@ {i} exit=$?\"; printf '%s\\n' \"$(cat /tmp/out)\""
        for i, (applet, stdin, _) in enumerate(cases))
    script += f"\nq /bin/busybox nslookup {PROXY_HOST} >/tmp/out 2>&1; echo \"@@ nslookup exit=$?\"; cat /tmp/out"
    result = emulate(helper, image_root, network, script)
    blocks = _blocks(result.stdout)
    for i, (applet, _, expected) in enumerate(cases):
        exit_line, out = blocks[str(i)]
        assert exit_line == "exit=0" and out == expected, (applet, exit_line, out, result.stderr)
    exit_line, out = blocks["nslookup"]
    assert exit_line == "exit=0" and f"Name:\t{PROXY_HOST}" in out, out


def test_baseline_a_tunnel_s_work(helper, image_root, network, start_proxy, certs, tmp_path):
    """stunnel carries a request, curl reaches the target through it, openssl completes the
    handshakes, and the startup checks' openssl commands read the files: all emulated."""
    start_proxy()
    work = tmp_path / "work"
    work.mkdir()
    work.chmod(0o755)
    for name, data in (("ca.crt", certs.upstream_ca.cert_pem), ("client.crt", certs.client.cert_pem),
                       ("client.key", certs.client.key_pem), ("inspection.crt", certs.inspection_ca.cert_pem)):
        write_file(work / name, data)
    write_file(work / "stunnel.conf", f"""foreground = yes
pid =
debug = 5
[egress]
client = yes
accept = 127.0.0.1:8443
connect = {PROXY_HOST}:8443
delay = yes
sni = {PROXY_HOST}
checkHost = {PROXY_HOST}
verifyChain = yes
CAfile = /work/ca.crt
cert = /work/client.crt
key = /work/client.key
sslVersionMin = TLSv1.2
""".encode())
    tls = (f"-connect {PROXY_HOST}:8443 -servername {PROXY_HOST} -verify_hostname {PROXY_HOST} "
           "-verify_return_error -CAfile /work/ca.crt -cert /work/client.crt -key /work/client.key")
    script = f"""
for v in tls1_2 tls1_3; do
    q /usr/bin/openssl s_client {tls} -$v </dev/null >/tmp/out 2>&1
    echo "@@ s_client-$v exit=$?"; grep -E '^(New, |Verification: )' /tmp/out
done
q /usr/bin/openssl crl2pkcs7 -nocrl -certfile /work/ca.crt >/tmp/p7 && q /usr/bin/openssl pkcs7 -print_certs -in /tmp/p7 >/tmp/certs
echo "@@ crl2pkcs7 exit=$?"; grep -c -- '-----BEGIN CERTIFICATE-----' /tmp/certs
q /usr/bin/openssl x509 -in /work/client.crt -noout -subject -nameopt RFC2253 -enddate -dateopt iso_8601 -fingerprint -sha256 >/tmp/out
echo "@@ x509 exit=$?"; sed -n 's/^subject=//p' /tmp/out
q /usr/bin/openssl pkey -in /work/client.key -passin pass: -pubout -outform DER >/tmp/k
q /usr/bin/openssl x509 -in /work/client.crt -noout -pubkey >/tmp/c.pem && q /usr/bin/openssl pkey -pubin -in /tmp/c.pem -outform DER >/tmp/c
echo "@@ match exit=$?"; cmp -s /tmp/k /tmp/c && echo same
qemu-x86_64 -cpu {CPU} -L /img /img/usr/bin/stunnel /work/stunnel.conf >/tmp/stunnel.log 2>&1 &
stunnel=$!
for _ in $(seq 1 50); do grep -q 'Configuration successful' /tmp/stunnel.log && break; sleep 0.2; done
q /usr/bin/curl -sS --max-time 20 --proxy http://127.0.0.1:8443 --proxytunnel --cacert /work/inspection.crt \\
    https://target.example.org:8444/hello >/tmp/out 2>&1
echo "@@ curl exit=$?"; printf '%s\n' "$(cat /tmp/out)"
kill "$stunnel"; wait "$stunnel"
echo "@@ stunnel exit=$?"; grep -c 'accepted connection from' /tmp/stunnel.log
"""
    result = emulate(helper, image_root, network, script, work=work)
    blocks = _blocks(result.stdout)
    for v, protocol in (("tls1_2", "TLSv1.2"), ("tls1_3", "TLSv1.3")):
        exit_line, out = blocks[f"s_client-{v}"]
        assert exit_line == "exit=0" and f"New, {protocol}," in out and "Verification: OK" in out, out
    assert blocks["crl2pkcs7"] == ("exit=0", "1"), blocks["crl2pkcs7"]
    assert blocks["x509"] == ("exit=0", "CN=client1.example.org"), blocks["x509"]
    assert blocks["match"] == ("exit=0", "same"), blocks["match"]
    exit_line, out = blocks["curl"]
    assert exit_line == "exit=0" and out == "hello from target", (out, result.stderr)
    # stunnel ended by the kill, its SIGTERM: 0, as stunnel ends on it; a death by another signal is not.
    assert blocks["stunnel"] == ("exit=0", "1"), (blocks["stunnel"], result.stderr)


def test_baseline_the_controls_die_on_the_model(helper, image_root, network):
    script = "\n".join(
        f"qemu-x86_64 -cpu {cpu} /usr/local/bin/control-{c} >/tmp/out 2>&1; "
        f"echo \"@@ {c}-{label} exit=$?\"; cat /tmp/out"
        for c in ("popcnt", "cx16", "lahf", "sse3") for cpu, label in ((CPU, "v1"), ("max", "max")))
    blocks = _blocks(emulate(helper, image_root, network, script).stdout)
    for c, result in (("popcnt", "8"), ("cx16", "1"), ("lahf", "ok 255"), ("sse3", "256")):
        exit_line, out = blocks[f"{c}-v1"]
        assert exit_line == "exit=132", (c, exit_line, out)  # 128 + SIGILL
        assert blocks[f"{c}-max"] == ("exit=0", result), blocks[f"{c}-max"]


def _quote(text):
    return "'" + text.replace("'", "'\\''") + "'"


def _blocks(stdout):
    """Lines after "@@ NAME [exit=N]" up to the next such line: {NAME: (exit=N, text)}."""
    blocks, name = {}, None
    for line in stdout.splitlines():
        if line.startswith("@@ "):
            parts = line[3:].split(" ", 1)
            name = parts[0]
            blocks[name] = [parts[1] if len(parts) > 1 else "", []]
        elif name is not None:
            blocks[name][1].append(line)
    return {k: (v[0], "\n".join(v[1])) for k, v in blocks.items()}
