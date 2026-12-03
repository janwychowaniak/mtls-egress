"""The Compose recipe under rootless Docker: the CI job rootless-docker (SPEC §10.2, §11.1).

Skipped unless MTLS_EGRESS_ROOTLESS_DOCKER=1, with DOCKER_HOST naming the user's
rootless daemon, which holds the image under test; the harness then runs there
too. The key is prepared as the README says, the file runs with the
`docker compose` plugin, and the limits of SPEC §9 are compared with the cgroup
controllers delegated to the user. Without the cpu controller Docker refuses the
file's `cpus`, and the override file the README gives brings the tunnel up.
"""
import json
import os
import pathlib
import pwd
import shutil
import stat

import pytest

from conftest import PROXY_HOST, docker, unique, write_file
from test_compose import Compose, IMAGE_REPO, request, serving, write_env

pytestmark = pytest.mark.skipif(not os.environ.get("MTLS_EGRESS_ROOTLESS_DOCKER"),
                                reason="the CI job rootless-docker: MTLS_EGRESS_ROOTLESS_DOCKER=1")

REPO = pathlib.Path(__file__).resolve().parent.parent
UID = os.getuid()
CONTROLLERS = pathlib.Path(f"/sys/fs/cgroup/user.slice/user-{UID}.slice/user@{UID}.service/cgroup.controllers")
# What the file's limits look like inside the container when the controller is delegated.
LIMITS = {"memory": ("memory.max", "268435456"), "pids": ("pids.max", "1200"), "cpu": ("cpu.max", "100000 100000")}


def subordinate(path, name):
    """The first subordinate ID of the user in /etc/subuid or /etc/subgid."""
    for line in pathlib.Path(path).read_text().splitlines():
        user, start, _ = line.split(":")
        if user == name:
            return int(start)
    raise AssertionError(f"{name} has no range in {path}")


def test_rootless_docker_the_recipe(image, network, start_proxy, run_client, certs, tmp_path):
    start_proxy()
    user = pwd.getpwuid(UID).pw_name
    delegated = set(CONTROLLERS.read_text().split())
    print(f"controllers delegated to {user}: {sorted(delegated)}")

    # The operator's directory, and the key as the README prepares it: the group that container
    # GID 65532 maps to, set by a one-off container whose root is the user, and mode 0440.
    d = tmp_path / "recipe"
    (d / "certs").mkdir(parents=True)
    shutil.copyfile(REPO / "docker-compose.yml", d / "docker-compose.yml")
    write_file(d / "certs" / "ca.crt", certs.upstream_ca.cert_pem)
    write_file(d / "certs" / "client.crt", certs.client.cert_pem)
    write_file(d / "certs" / "client.key", certs.client.key_pem, mode=0o600)
    (d / "certs").chmod(0o755)
    docker("run", "--rm", "--user", "0", "-v", f"{d / 'certs'}:/c", "--entrypoint", "chgrp", image, "65532",
           "/c/client.key")
    (d / "certs" / "client.key").chmod(0o440)
    key = (d / "certs" / "client.key").stat()
    mapped_gid = subordinate("/etc/subgid", user) + 65532 - 1
    assert (key.st_uid, key.st_gid, stat.S_IMODE(key.st_mode)) == (UID, mapped_gid, 0o440), key

    name = unique("recipe")
    tag = unique("rootless")
    docker("tag", image, f"{IMAGE_REPO}:{tag}")
    write_env(d, {"MTLS_CERT_DIR": "./certs", "MTLS_UPSTREAM_HOST": PROXY_HOST, "MTLS_UPSTREAM_PORT": "8443",
                  "MTLS_NETWORK": network, "MTLS_CONTAINER_NAME": name, "MTLS_IMAGE_TAG": tag})
    compose = Compose("plugin", d)
    try:
        up = compose("up", "-d", check=False)
        print(f"up exited {up.returncode}:\n{up.stdout}{up.stderr}")
        if "cpu" in delegated:
            assert up.returncode == 0, up.stderr
            cpu_max = LIMITS["cpu"][1]
        else:
            # Without the cpu controller, Docker refuses the file's `cpus`, and the tunnel does
            # not start; an override file with `cpus: 0` takes the CPU limit away, as the README says.
            assert up.returncode != 0 and "NanoCPUs can not be set" in up.stdout + up.stderr, up.stderr
            (d / "docker-compose.override.yml").write_text(
                'version: "2.4"\nservices:\n  mtls-egress:\n    cpus: 0\n')
            up = compose("up", "-d", check=False)
            assert up.returncode == 0, up.stdout + up.stderr
            cpu_max = None
        serving(name)
        request(run_client, name, "egress")

        # The process: 65532 in the container, a subordinate UID of the user on the host.
        assert docker("exec", name, "id", "-u").stdout.strip() == "65532"
        pid = docker("inspect", "-f", "{{.State.Pid}}", name).stdout.strip()
        status = pathlib.Path(f"/proc/{pid}/status")
        if status.exists():
            uids = next(line for line in status.read_text().splitlines() if line.startswith("Uid:")).split()[1:]
            assert set(uids) == {str(subordinate("/etc/subuid", user) + 65532 - 1)}, uids

        # The limits, as far as the controllers delegated to the user carry them.
        inside = {c: docker("exec", name, "cat", f"/sys/fs/cgroup/{f}", check=False).stdout.strip()
                  for c, (f, _) in LIMITS.items()}
        print(f"inside the container: {json.dumps(inside)}")
        for controller, (_, value) in LIMITS.items():
            if controller in delegated and controller != "cpu":
                assert inside[controller] == value, (controller, inside)
        if cpu_max:
            assert inside["cpu"] == cpu_max, inside
        assert docker("port", name).stdout.strip() == ""
    finally:
        compose("down", check=False)
        docker("rm", "-f", name, check=False)
        docker("rmi", f"{IMAGE_REPO}:{tag}", check=False)
