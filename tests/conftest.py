"""The test harness: Docker, the fake upstream, the certificates and the tunnel.

Run from the repository root, against an image built beforehand:

    DOCKER_BUILDKIT=0 docker build --build-arg VERSION="$(cat VERSION)" -t mtls-egress:dev .
    MTLS_EGRESS_TEST_IMAGE=mtls-egress:dev uv run --with pytest --with cryptography pytest -q tests

Every container and network the tests create is named mtls-egress-test-<run>-*,
the fake upstream's image is mtls-egress-test-upstream:<run>, T18's docker-compose
1.x images are mtls-egress-test-compose:<version>-<run>, and T18 tags the image
under test as ghcr.io/janwychowaniak/mtls-egress:mtls-egress-test-<run>; the tests
remove exactly those, so runs side by side on one daemon leave each other alone.
MTLS_EGRESS_TEST_KEEP=1 builds the images as mtls-egress-test-upstream:keep and
mtls-egress-test-compose:<version>-keep and keeps them.
"""
import os
import pathlib
import re
import secrets
import subprocess
import time

import pytest

import pki

IMAGE = os.environ.get("MTLS_EGRESS_TEST_IMAGE", "mtls-egress:dev")
RUN = secrets.token_hex(3)
PREFIX = f"mtls-egress-test-{RUN}"
KEEP = bool(os.environ.get("MTLS_EGRESS_TEST_KEEP"))
UPSTREAM_IMAGE = f"mtls-egress-test-upstream:{'keep' if KEEP else RUN}"
HERE = pathlib.Path(__file__).resolve().parent
PROXY_HOST = "proxy.example.net"
TARGET = "target.example.org:8080"
UID = 65532
CERTS = "/etc/mtls-egress/certs"
# The recipes' limits (README: "The ceiling"): open files, processes and threads, memory, CPU.
RECIPE_LIMITS = ["--ulimit", "nofile=2048:2048", "--pids-limit", "1200", "--memory", "256m", "--cpus", "1.0"]
TARGET_TLS = "target.example.org:8444"
HARDENING = ["--read-only", "--tmpfs", f"/run/mtls-egress:size=1m,mode=0700,uid={UID},gid={UID}",
             "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
# The fake upstream's own stunnel derives its client limit from the open-files
# limit like the tunnel's does; with plenty of files it is never the one that runs out.
ROOMY = ["--ulimit", "nofile=16384:16384"]
O7 = re.compile(r"LOG5\[\d+\]: Service \[(?P<service>[^]]+)\] accepted connection from (?P<addr>[0-9.]+:\d+)")

_counter = iter(range(1, 10_000))


def unique(role):
    return f"{PREFIX}-{role}-{next(_counter)}"


def docker(*args, check=True, input=None, timeout=180, env=None):
    proc = subprocess.run(["docker", *map(str, args)], capture_output=True, text=True,
                          input=input, timeout=timeout, env=env)
    if check and proc.returncode != 0:
        raise AssertionError(f"docker {' '.join(map(str, args))} exited {proc.returncode}\n"
                             f"{proc.stdout}\n{proc.stderr}")
    return proc


def logs(name):
    """stdout and stderr of a container in one stream, in order."""
    return subprocess.run(["docker", "logs", name], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, timeout=60).stdout


def wait_for(predicate, timeout=20, interval=0.25, what="condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {what}")


def listening(name, port):
    """True once a socket of the container listens on the port (/proc/net/tcp)."""
    proc = docker("exec", name, "cat", "/proc/net/tcp", check=False)
    return f":{port:04X} 00000000:0000 0A" in proc.stdout


def write_file(path, data, mode=0o644):
    path.write_bytes(data)
    path.chmod(mode)


# --- the session's fixed parts -----------------------------------------------

@pytest.fixture(scope="session", autouse=True)
def cleanup():
    yield
    # Unanchored: docker-compose 1.x renames a container it fails to recreate to <id>_<name>.
    names = docker("ps", "-a", "--filter", f"name={PREFIX}-", "--format", "{{.Names}}",
                   check=False).stdout.split()
    for name in names:
        docker("rm", "-f", name, check=False)
    docker("network", "rm", f"{PREFIX}-net", check=False)
    if not KEEP:
        docker("rmi", UPSTREAM_IMAGE, check=False)  # by tag: an identical build of another run keeps its own


@pytest.fixture(scope="session")
def image():
    docker("image", "inspect", IMAGE)
    return IMAGE


@pytest.fixture(scope="session")
def upstream_image():
    docker("build", "-t", UPSTREAM_IMAGE, HERE / "fake_upstream", timeout=900,
           env={**os.environ, "DOCKER_BUILDKIT": "0"})
    return UPSTREAM_IMAGE


@pytest.fixture(scope="session")
def network():
    name = f"{PREFIX}-net"
    docker("network", "create", name)
    return name


class Pki:
    """The standard set: a client CA the fake proxy trusts, the CA the tunnel trusts,
    a foreign CA, and the certificates issued by them."""

    def __init__(self):
        self.client_ca = pki.Ca("Example Client CA")
        self.upstream_ca = pki.Ca("Example Egress CA")
        self.foreign_ca = pki.Ca("Foreign CA")
        self.client = self.client_ca.issue("client1.example.org")
        self.client2 = self.client_ca.issue("client2.example.org")
        self.server = self.upstream_ca.issue(PROXY_HOST, server=True, dns=[PROXY_HOST])
        self.server_other = self.upstream_ca.issue("other.example.net", server=True,
                                                   dns=["other.example.net"])
        self.server_foreign = self.foreign_ca.issue(PROXY_HOST, server=True, dns=[PROXY_HOST])
        # The target's own certificate, re-signed as an inspecting proxy would.
        self.inspection_ca = pki.Ca("Example Inspection CA")
        self.target = self.inspection_ca.issue("target.example.org", server=True,
                                               dns=["target.example.org"])
        # A client certificate from a CA the fake proxy does not trust.
        self.stranger_ca = pki.Ca("Stranger Client CA")
        self.client_stranger = self.stranger_ca.issue("client1.example.org")


@pytest.fixture(scope="session")
def certs():
    return Pki()


@pytest.fixture(scope="session")
def proxy_pki(certs, tmp_path_factory):
    """The fake proxy's files, mounted at /pki."""
    d = tmp_path_factory.mktemp("proxy-pki")
    d.chmod(0o755)
    write_file(d / "client-ca.crt", certs.client_ca.cert_pem)
    write_file(d / "upstream-ca.crt", certs.upstream_ca.cert_pem)
    write_file(d / "client.crt", certs.client.cert_pem)
    write_file(d / "client.key", certs.client.key_pem)
    for name, leaf in (("server", certs.server), ("server-other", certs.server_other),
                       ("server-foreign", certs.server_foreign), ("target", certs.target)):
        write_file(d / f"{name}.crt", leaf.cert_pem)
        write_file(d / f"{name}.key", leaf.key_pem)
    return d


@pytest.fixture(scope="session")
def target(upstream_image, network, proxy_pki):
    """Plain HTTP on 8080, HTTPS on 8444, and on 8445 TLS that closes without an answer."""
    name = f"{PREFIX}-target"
    docker("run", "-d", "--name", name, "--network", network, "--network-alias", "target.example.org",
           *ROOMY, "-v", f"{proxy_pki}:/pki:ro", upstream_image, "python3", "/app/fakeup.py", "target",
           "--ident", "target", "--tls-listen", "0.0.0.0:8444", "--tls-hangup-listen", "0.0.0.0:8445",
           "--tls-cert", "/pki/target.crt", "--tls-key", "/pki/target.key")
    for port in (8080, 8444, 8445):
        wait_for(lambda: listening(name, port), what=f"the target on {port}")
    return name


# --- per test ----------------------------------------------------------------

@pytest.fixture
def start_proxy(upstream_image, network, proxy_pki, target):
    started = []

    def start(ident="proxy", cert="server", tls_max=None, deny=None, hangup=None, alias=PROXY_HOST):
        name = unique("proxy")
        env = ["-e", f"FAKE_SERVER_CERT={cert}.crt", "-e", f"FAKE_SERVER_KEY={cert}.key",
               "-e", f"FAKE_IDENT={ident}"]
        if tls_max:
            env += ["-e", f"FAKE_TLS_MAX={tls_max}"]
        if deny:
            env += ["-e", f"FAKE_DENY={deny}"]
        if hangup:
            env += ["-e", f"FAKE_HANGUP={hangup}"]
        docker("run", "-d", "--name", name, "--network", network, "--network-alias", alias,
               *ROOMY, "-v", f"{proxy_pki}:/pki:ro", *env, upstream_image, "sh", "/app/upstream.sh")
        started.append(name)
        wait_for(lambda: listening(name, 8443), what=f"the proxy {name}")
        return name

    yield start
    for name in started:
        docker("rm", "-f", name, check=False)


@pytest.fixture
def make_certs_dir(tmp_path, certs, upstream_image):
    """A directory for the tunnel's mount: ca.crt, client.crt, client.key at 0644,
    or what the test passes. Files the test hands to other owners are given back."""
    made = []

    def make(ca=None, cert=None, key=None, extra=None):
        d = tmp_path / f"certs-{len(made)}"
        d.mkdir()
        d.chmod(0o755)
        write_file(d / "ca.crt", certs.upstream_ca.cert_pem if ca is None else ca)
        write_file(d / "client.crt", certs.client.cert_pem if cert is None else cert)
        write_file(d / "client.key", certs.client.key_pem if key is None else key)
        for fname, data in (extra or {}).items():
            write_file(d / fname, data)
        made.append(d)
        return d

    yield make
    for d in made:
        as_root(upstream_image, d, f"chown -R {os.getuid()}:{os.getgid()} /d && chmod -R u+rwX /d")


def as_root(upstream_image, directory, script):
    """Run a shell script as root over a host directory mounted at /d."""
    return docker("run", "--rm", "--user", "0", "-v", f"{directory}:/d", upstream_image,
                  "sh", "-c", script)


class Tunnel:
    def __init__(self, name):
        self.name = name

    def logs(self):
        return logs(self.name)

    def exec(self, *args, check=False):
        return docker("exec", self.name, *args, check=check)

    def accepted(self):
        return [m.groupdict() for m in O7.finditer(self.logs())]


@pytest.fixture
def start_tunnel(image, network):
    started = []

    def start(certs_dir, env=None, extra=(), wait=True, hardening=True):
        name = unique("tunnel")
        args = ["run", "-d", "--name", name, "--network", network]
        if hardening:
            args += HARDENING
        args += ["-v", f"{certs_dir}:{CERTS}:ro",
                 "-e", f"MTLS_UPSTREAM_HOST={PROXY_HOST}", "-e", "MTLS_UPSTREAM_PORT=8443"]
        for key, value in (env or {}).items():
            args += ["-e", f"{key}={value}"]
        docker(*args, *extra, image)
        started.append(name)
        tunnel = Tunnel(name)
        if wait:
            def ready():
                state = docker("inspect", "-f", "{{.State.Running}}", name).stdout.strip()
                if state != "true":
                    raise AssertionError(f"tunnel {name} stopped:\n{tunnel.logs()}")
                return tunnel.exec("mtls-egress-health").returncode == 0
            wait_for(ready, what=f"the tunnel {name}")
        return tunnel

    yield start
    for name in started:
        docker("rm", "-f", name, check=False)


@pytest.fixture
def run_tunnel_once(image, network):
    """Start the image in the foreground and return (exit code, stdout, stderr):
    for startup checks that end the container."""
    def run(certs_dir=None, env=None, extra=(), hardening=True, base_env=True):
        args = ["run", "--rm", "--name", unique("once"), "--network", network]
        if hardening:
            args += HARDENING
        if certs_dir is not None:
            args += ["-v", f"{certs_dir}:{CERTS}:ro"]
        merged = {"MTLS_UPSTREAM_HOST": PROXY_HOST, "MTLS_UPSTREAM_PORT": "8443"} if base_env else {}
        merged.update(env or {})
        for key, value in merged.items():
            if value is not None:
                args += ["-e", f"{key}={value}"]
        proc = docker(*args, *extra, image, check=False, timeout=60)
        return proc.returncode, proc.stdout, proc.stderr

    return run


@pytest.fixture
def run_client(upstream_image, network):
    """A client of the tunnel in a container of its own; returns (exit code, values, lines)."""
    def run(tunnel, *args, target=TARGET, detach=False, name=None):
        cmd = ["python3", "/app/fakeup.py", "client", "--tunnel", f"{tunnel.name}:8443",
               "--target", target, *args]
        if detach:
            docker("run", "-d", "--name", name or unique("client"), "--network", network,
                   upstream_image, *cmd)
            return None
        proc = docker("run", "--rm", "--name", unique("client"), "--network", network,
                      upstream_image, *cmd, check=False, timeout=90)
        lines = proc.stdout.splitlines()
        values = {}
        for line in lines:
            key, _, value = line.partition("=")
            values.setdefault(key, []).append(value)
        return proc.returncode, values, lines

    return run
