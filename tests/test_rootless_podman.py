"""The Podman recipe on rootless Podman: the CI job rootless-podman (SPEC §10.3, §11.1).

Skipped unless MTLS_EGRESS_PODMAN=1. The tests run in order, as one operator's
history: podman/mtls-egress-podman.sh from a directory with .env and ./certs,
a first install, an upgrade, a crash, two failed upgrades, a client, and
podman-compose 1.0.3 on the Compose file. Everything carries mtls-egress-test-<run>,
and the module undoes what it did: the unit, the containers, the network, the
images, and lingering when the script turned it on.

The user's systemd must be reachable: under CI, lingering is turned on and
XDG_RUNTIME_DIR set before Podman first runs, since Podman keeps the runtime
directory of its first run and refuses another one later.
"""
import os
import pathlib
import re
import shutil
import subprocess

import pytest

from conftest import HERE, PREFIX, PROXY_HOST, wait_for, write_file

pytestmark = pytest.mark.skipif(not os.environ.get("MTLS_EGRESS_PODMAN"),
                                reason="the CI job rootless-podman: MTLS_EGRESS_PODMAN=1")

REPO = HERE.parent
SCRIPT = REPO / "podman" / "mtls-egress-podman.sh"
IMAGE_REPO = "ghcr.io/janwychowaniak/mtls-egress"
NAME = f"{PREFIX}-tunnel"
NET = f"{PREFIX}-net"
UNIT = f"container-{NAME}.service"
UNITS = pathlib.Path(os.environ.get("XDG_CONFIG_HOME", pathlib.Path.home() / ".config")) / "systemd" / "user"
TAG = {variant: f"{PREFIX}-{variant}" for variant in ("a", "b", "broken")}


def run(*args, check=True, input=None, timeout=180, cwd=None, env=None):
    proc = subprocess.run([str(a) for a in args], capture_output=True, text=True, input=input,
                          timeout=timeout, cwd=cwd, env=env)
    if check and proc.returncode != 0:
        raise AssertionError(f"{' '.join(map(str, args))} exited {proc.returncode}\n{proc.stdout}\n{proc.stderr}")
    return proc


def podman(*args, **kwargs):
    return run("podman", *args, **kwargs)


def linger():
    out = run("loginctl", "show-user", os.environ.get("USER") or run("id", "-un").stdout.strip(),
              "--property=Linger", check=False).stdout.strip()
    return out == "Linger=yes"


def state():
    """(unit's active state, container Id, running, image name), or None in place of what is not there."""
    active = run("systemctl", "--user", "is-active", UNIT, check=False).stdout.strip()
    out = podman("inspect", "--format", "{{.Id}} {{.State.Running}} {{.ImageName}}", NAME, check=False)
    if out.returncode != 0:
        return active, None, None, None
    cid, running, image = out.stdout.split()
    return active, cid, running == "true", image


@pytest.fixture(scope="module")
def operator(image, certs, tmp_path_factory):
    """An operator's directory and the images, and the cleanup of everything the module did."""
    was_lingering = linger()
    created_units = not UNITS.exists()
    d = tmp_path_factory.mktemp("podman-operator")
    (d / "certs").mkdir()
    write_file(d / "certs" / "ca.crt", certs.upstream_ca.cert_pem)
    write_file(d / "certs" / "client.crt", certs.client.cert_pem)
    write_file(d / "certs" / "client.key", certs.client.key_pem, mode=0o400)
    (d / ".env").write_text(f"MTLS_CERT_DIR=./certs\nMTLS_UPSTREAM_HOST={PROXY_HOST}\nMTLS_UPSTREAM_PORT=8443\n"
                            f"MTLS_NETWORK={NET}\nMTLS_CONTAINER_NAME={NAME}\nMTLS_IMAGE_TAG={TAG['a']}\n")
    # The image under test, moved over from Docker; `podman load` names it docker.io/library/<name>.
    save = subprocess.Popen(["docker", "save", image], stdout=subprocess.PIPE)
    out = subprocess.run(["podman", "load"], stdin=save.stdout, capture_output=True, text=True, timeout=600)
    assert save.wait() == 0 and out.returncode == 0, out.stderr
    loaded = re.search(r"Loaded image: (\S+)", out.stdout).group(1)
    podman("tag", loaded, f"{IMAGE_REPO}:{TAG['a']}")
    podman("untag", f"{IMAGE_REPO}:{TAG['a']}", loaded)  # with a name: without one, untag removes every name
    build = d / "build"
    build.mkdir()
    (build / "Containerfile.b").write_text(f"FROM {IMAGE_REPO}:{TAG['a']}\nLABEL mtls-egress-test=b\n")
    (build / "Containerfile.broken").write_text(f'FROM {IMAGE_REPO}:{TAG["a"]}\nENTRYPOINT ["/bin/false"]\n')
    for variant in ("b", "broken"):
        podman("build", "-q", "-t", f"{IMAGE_REPO}:{TAG[variant]}", "-f", build / f"Containerfile.{variant}", build,
               timeout=600)
    yield d
    run("systemctl", "--user", "stop", UNIT, check=False)
    run("systemctl", "--user", "disable", UNIT, check=False)
    for f in (UNITS / UNIT, UNITS / f"{UNIT}.previous"):
        f.unlink(missing_ok=True)
    run("systemctl", "--user", "daemon-reload", check=False)
    run("systemctl", "--user", "reset-failed", UNIT, check=False)
    podman("rm", "-f", "-t", "0", "--ignore", NAME, f"{PREFIX}-client", f"{PREFIX}-compose", check=False)
    podman("network", "rm", NET, check=False)
    for variant in ("broken", "b", "a"):
        podman("rmi", f"{IMAGE_REPO}:{TAG[variant]}", check=False)
    if created_units:
        for directory in (UNITS, UNITS.parent):
            if directory.exists() and not any(directory.iterdir()):
                directory.rmdir()
    if not was_lingering:
        run("loginctl", "disable-linger", check=False)


def script(operator, env_file=None, **env):
    args = [SCRIPT] + ([env_file] if env_file else [])
    return run(*args, check=False, cwd=operator, env={**os.environ, **env}, timeout=300)


def test_podman_a_name_with_whitespace_stops_the_script(operator):
    lingering = linger()
    bad = operator / "bad.env"
    bad.write_text((operator / ".env").read_text() + "export MTLS_LISTEN_PORT=9443\n")
    result = script(operator, "bad.env")
    assert result.returncode == 1, result.stdout + result.stderr
    assert "a variable name may not contain whitespace: export MTLS_LISTEN_PORT" in result.stderr
    assert not (UNITS / UNIT).exists() and linger() == lingering


def test_podman_the_first_install(operator):
    lingering = linger()
    result = script(operator)
    assert result.returncode == 0, result.stdout + result.stderr
    assert linger() and (lingering or "lingering is on for" in result.stdout), result.stdout
    active, cid, running, image = state()
    assert (active, running, image) == ("active", True, f"{IMAGE_REPO}:{TAG['a']}"), state()
    # keep-id: 65532 in the container is the user on the host.
    assert podman("exec", NAME, "id", "-u").stdout.strip() == "65532"
    hosts = podman("top", NAME, "huser").stdout.split()[1:]
    assert hosts and set(hosts) == {str(os.getuid())}, hosts
    inside = podman("exec", NAME, "sh", "-c",
                    "cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max /sys/fs/cgroup/cpu.max; ulimit -n; "
                    "stat -c '%u %a' /run/mtls-egress; grep -E '^(CapEff|NoNewPrivs)' /proc/1/status; "
                    "touch /etc/x 2>&1 || true").stdout.splitlines()
    assert inside[:6] == ["268435456", "1200", "100000 100000", "2048", "65532 700", "CapEff:\t0000000000000000"], inside
    assert inside[6] == "NoNewPrivs:\t1" and "Read-only file system" in inside[7], inside
    assert podman("healthcheck", "run", NAME, check=False).returncode == 0
    assert podman("inspect", "--format", "{{.HostConfig.LogConfig.Type}}", NAME).stdout.strip() == "journald"
    assert podman("port", NAME).stdout.strip() == ""


def test_podman_an_upgrade_to_another_image(operator):
    result = script(operator, MTLS_IMAGE_TAG=TAG["b"])
    assert result.returncode == 0, result.stdout + result.stderr
    active, cid, running, image = state()
    assert (active, running, image) == ("active", True, f"{IMAGE_REPO}:{TAG['b']}"), state()
    assert not (UNITS / f"{UNIT}.previous").exists()


def test_podman_a_crash_brings_the_new_image_back(operator):
    before = state()[1]
    podman("kill", "-s", "KILL", NAME)

    def back():
        now = state()
        return now[0] == "active" and now[1] not in (None, before) and now[2] and now
    active, cid, running, image = wait_for(back, timeout=30, interval=0.5, what="the unit's restart")
    assert (active, image) == ("active", f"{IMAGE_REPO}:{TAG['b']}"), state()


def test_podman_an_upgrade_to_a_tag_that_does_not_exist(operator):
    before = state()
    result = script(operator, MTLS_IMAGE_TAG=f"{PREFIX}-missing")
    assert result.returncode == 1 and "the running tunnel was not touched" in result.stderr, result.stderr
    assert state() == before


def test_podman_an_upgrade_to_an_image_that_exits_at_once(operator):
    result = script(operator, MTLS_IMAGE_TAG=TAG["broken"])
    assert result.returncode == 1, result.stdout + result.stderr
    assert "the previous unit runs again, on the image it had" in result.stdout, result.stdout
    active, cid, running, image = state()
    assert (active, running, image) == ("active", True, f"{IMAGE_REPO}:{TAG['b']}"), state()


def test_podman_a_client_finds_the_tunnel_and_the_record_names_it(operator):
    """aardvark-dns resolves the tunnel's name, and answers the clients command's reverse lookup
    with the client container's name alone."""
    client = f"{PREFIX}-client"
    # The tunnel was just started again by the rollback before: the client comes once it serves,
    # and it tries until it gets through.
    wait_for(lambda: podman("exec", NAME, "mtls-egress-health", check=False).returncode == 0, timeout=60,
             what="the tunnel's healthcheck")
    podman("run", "-d", "--name", client, "--network", NET, f"{IMAGE_REPO}:{TAG['a']}",
           "sh", "-c", f"until nc -z -w 2 {NAME} 8443; do sleep 1; done; echo connected; exec sleep 300")
    address = wait_for(lambda: podman("inspect", "--format",
                                      "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", client).stdout.strip(),
                       what="the client's address")

    def record():
        out = podman("logs", NAME)
        return out.stdout + out.stderr
    try:
        wait_for(lambda: f"accepted connection from {address}:" in record(), timeout=30,
                 what="the client's connection in the record")
    except AssertionError as timeout:
        client_out = podman("logs", client)
        raise AssertionError(f"{timeout}\n--- the tunnel's log, last lines:\n"
                             + "\n".join(record().splitlines()[-15:])
                             + f"\n--- the client's output:\n{client_out.stdout}{client_out.stderr}") from None
    record = record()
    rows = podman("exec", "-i", NAME, "mtls-egress-clients", input=record).stdout.splitlines()
    mine = [row.split() for row in rows if row.startswith(f"{address} ")]
    assert mine and mine[0][-1] == client, rows


def test_podman_compose_1_0_3_does_not_run_the_file(operator):
    """podman-compose 1.0.3 passes ${VAR:-} on as it is, drops pids_limit, and Podman refuses the
    file's tmpfs options uid= and gid=; podman-compose still ends with exit code 0."""
    if not shutil.which("uvx"):
        pytest.skip("uvx runs podman-compose 1.0.3")
    project = operator / "compose"
    project.mkdir()
    shutil.copyfile(REPO / "docker-compose.yml", project / "docker-compose.yml")
    (project / ".env").write_text(f"MTLS_CERT_DIR={operator / 'certs'}\nMTLS_UPSTREAM_HOST={PROXY_HOST}\n"
                                  f"MTLS_UPSTREAM_PORT=8443\nMTLS_NETWORK={NET}\n"
                                  f"MTLS_CONTAINER_NAME={PREFIX}-compose\nMTLS_IMAGE_TAG={TAG['a']}\n")
    result = run("uvx", "--from", "podman-compose==1.0.3", "podman-compose", "-p", f"{PREFIX}-compose", "up", "-d",
                 check=False, cwd=project, timeout=300)
    out = result.stdout + result.stderr
    assert result.returncode == 0, out
    assert 'unknown mount option "uid=65532"' in out, out
    assert "MTLS_UPSTREAM_HOST=${MTLS_UPSTREAM_HOST:-}" in out and "--pids-limit" not in out, out
    assert podman("container", "exists", f"{PREFIX}-compose", check=False).returncode != 0
