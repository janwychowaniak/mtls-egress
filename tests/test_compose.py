"""The Compose recipe: T18 (SPEC §10.1).

docker-compose.yml renders, starts and is recreated after a change with the
`docker compose` plugin, and with docker-compose 1.29.2 and 1.25.0, which run
from throwaway containers (tests/compose_v1) with the setting the README gives
for Engine 29. Each run works in a directory of its own, as an operator would:
a copy of the file, a .env beside it and the certificates in ./certs.
"""
import json
import os
import re
import shutil
import subprocess

import pytest

from conftest import (HERE, KEEP, PREFIX, PROXY_HOST, RUN, Tunnel, docker, unique, wait_for,
                      write_file)

REPO = HERE.parent
VERSION = (REPO / "VERSION").read_text().strip()
IMAGE_REPO = "ghcr.io/janwychowaniak/mtls-egress"
CERTS = "/etc/mtls-egress/certs"
# The Ubuntu releases whose docker-compose package carries exactly these versions.
COMPOSE_V1 = {
    "1.25.0": "docker.io/library/ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214",
    "1.29.2": "docker.io/library/ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb",
}
# The README's setting for docker-compose 1.x on Engine 29.
API_SETTING = {"COMPOSE_API_VERSION": "1.44"}
SECOND = 1_000_000_000  # nanoseconds


def api(version):
    return tuple(int(part) for part in version.split("."))


@pytest.fixture(scope="module")
def compose_v1_image():
    built = {}

    def get(version):
        if version not in built:
            tag = f"mtls-egress-test-compose:{version}-{'keep' if KEEP else RUN}"
            docker("build", "-t", tag, "--build-arg", f"BASE={COMPOSE_V1[version]}",
                   "--build-arg", f"VERSION={version}", HERE / "compose_v1", timeout=900,
                   env={**os.environ, "DOCKER_BUILDKIT": "0"})
            built[version] = tag
        return built[version]

    yield get
    if not KEEP:
        for tag in built.values():
            docker("rmi", tag, check=False)


@pytest.fixture(scope="module")
def recipe_tag(image):
    """The image under test, under the name the recipe pulls, with a tag of this run."""
    docker("tag", image, f"{IMAGE_REPO}:{PREFIX}")
    yield PREFIX
    docker("rmi", f"{IMAGE_REPO}:{PREFIX}", check=False)  # by tag: the image keeps its own


@pytest.fixture
def operator_dir(tmp_path, certs):
    d = tmp_path / "recipe"
    (d / "certs").mkdir(parents=True)
    d.chmod(0o755)
    (d / "certs").chmod(0o755)
    shutil.copyfile(REPO / "docker-compose.yml", d / "docker-compose.yml")
    write_file(d / "certs" / "ca.crt", certs.upstream_ca.cert_pem)
    write_file(d / "certs" / "client.crt", certs.client.cert_pem)
    write_file(d / "certs" / "client.key", certs.client.key_pem)
    return d


def write_env(directory, values):
    (directory / ".env").write_text("".join(f"{key}={value}\n" for key, value in values.items()))


class Compose:
    """One tool over one operator's directory, under a project name of this run."""

    def __init__(self, tool, directory, v1_image=None):
        self.tool, self.directory, self.v1_image = tool, directory, v1_image
        self.project = unique("project")

    def __call__(self, *args, check=True):
        if self.tool == "plugin":
            # The host's own Compose settings stay out; the .env beside the file is the input.
            env = {k: v for k, v in os.environ.items() if not k.startswith(("MTLS_", "COMPOSE_"))}
            cmd = ["docker", "compose", "-p", self.project, *args]
            proc = subprocess.run(cmd, cwd=self.directory, env=env, capture_output=True, text=True,
                                  timeout=180)
        else:
            host = os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock")
            if not host.startswith("unix://"):
                pytest.skip("docker-compose 1.x runs in a container that needs the daemon's socket")
            d = self.directory
            # The directory sits at the same path as on the host, so relative paths resolve alike.
            cmd = ["docker", "run", "--rm", "--name", unique("compose-cli"), "--network", "none",
                   "-v", f"{host[len('unix://'):]}:/var/run/docker.sock", "-v", f"{d}:{d}", "-w", str(d),
                   self.v1_image, "docker-compose", "-p", self.project, *args]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if check and proc.returncode != 0:
            raise AssertionError(f"{self.tool}: {' '.join(args)} exited {proc.returncode}\n"
                                 f"{proc.stdout}\n{proc.stderr}")
        return proc


def remove_recipe(name):
    """The recipe's container, also under the <id>_<name> that docker-compose 1.x gives the old
    container of a recreate that fails."""
    for found in docker("ps", "-a", "--filter", f"name={name}$", "--format", "{{.Names}}").stdout.split():
        docker("rm", "-f", found, check=False)


def make_compose(tool, operator_dir, compose_v1_image):
    return Compose(tool, operator_dir, None if tool == "plugin" else compose_v1_image(tool))


def serving(name):
    """Wait until the recipe's container runs and its healthcheck passes; return its Id."""
    def ready():
        state = docker("inspect", "-f", "{{.State.Running}}", name, check=False).stdout.strip()
        if state == "false":
            raise AssertionError(f"{name} stopped:\n{Tunnel(name).logs()}")
        return state == "true" and docker("exec", name, "mtls-egress-health", check=False).returncode == 0
    wait_for(ready, timeout=30, what=f"the recipe's tunnel {name}")
    return docker("inspect", "-f", "{{.Id}}", name).stdout.strip()


def request(run_client, name, service):
    code, values, lines = run_client(Tunnel(name), "--path", "/hello")
    assert code == 0, lines
    assert values["connect"] == ["HTTP/1.1 200 Connection established"], lines
    assert {"service": service, "addr": values["local"][0]} in Tunnel(name).accepted()


def assert_declared(name, operator_dir, network, tag):
    """What the file declares, as the engine applied it."""
    c = json.loads(docker("inspect", name).stdout)[0]
    host, config = c["HostConfig"], c["Config"]
    assert config["Image"] == f"{IMAGE_REPO}:{tag}"
    assert host["ReadonlyRootfs"] is True
    assert host["Tmpfs"] == {"/run/mtls-egress": "size=1m,mode=0700,uid=65532,gid=65532"}
    assert host["CapDrop"] == ["ALL"]
    assert host["SecurityOpt"] == ["no-new-privileges:true"]
    assert host["Ulimits"] == [{"Name": "nofile", "Soft": 2048, "Hard": 2048}]
    assert host["PidsLimit"] == 1200
    assert host["Memory"] == 256 * 1024 * 1024
    assert host["NanoCpus"] == SECOND
    assert host["RestartPolicy"]["Name"] == "unless-stopped"
    assert host["LogConfig"] == {"Type": "json-file", "Config": {"max-file": "5", "max-size": "10m"}}
    health = {k: v for k, v in config["Healthcheck"].items() if v}
    assert health == {"Test": ["CMD", "/usr/local/bin/mtls-egress-health"], "Interval": 30 * SECOND,
                      "Timeout": 5 * SECOND, "StartPeriod": 10 * SECOND, "Retries": 3}, health
    # No port on the host, and the tunnel's own network only.
    assert not host.get("PortBindings"), host.get("PortBindings")
    assert not any(c["NetworkSettings"]["Ports"].values()), c["NetworkSettings"]["Ports"]
    assert list(c["NetworkSettings"]["Networks"]) == [network]
    # The directory, read-only, from the relative path in .env.
    mounts = [(m["Type"], m["Source"], m["Destination"], m["RW"]) for m in c["Mounts"]]
    assert mounts == [("bind", str(operator_dir / "certs"), CERTS, False)], mounts
    env = dict(entry.split("=", 1) for entry in config["Env"])
    assert env["MTLS_UPSTREAM_HOST"] == PROXY_HOST and env["MTLS_UPSTREAM_PORT"] == "8443", env


@pytest.mark.parametrize("tool", ["plugin", "1.29.2", "1.25.0"])
def test_t18_the_compose_file_renders_starts_and_is_recreated(tool, network, start_proxy, run_client,
                                                             operator_dir, recipe_tag,
                                                             compose_v1_image):
    start_proxy()
    name = unique("recipe")
    env = {"MTLS_CERT_DIR": "./certs", "MTLS_UPSTREAM_HOST": PROXY_HOST, "MTLS_UPSTREAM_PORT": "8443",
           "MTLS_NETWORK": network, "MTLS_CONTAINER_NAME": name, "MTLS_IMAGE_TAG": recipe_tag}
    if tool != "plugin":
        env.update(API_SETTING)
    write_env(operator_dir, env)
    compose = make_compose(tool, operator_dir, compose_v1_image)
    try:
        rendered = compose("config").stdout
        assert f"image: {IMAGE_REPO}:{recipe_tag}" in rendered, rendered
        assert f"{operator_dir / 'certs'}" in rendered, rendered

        compose("up", "-d")
        first = serving(name)
        assert_declared(name, operator_dir, network, recipe_tag)
        request(run_client, name, "egress")

        # A change in .env recreates the container, which carries it.
        env["MTLS_SERVICE_NAME"] = "egress-t18"
        write_env(operator_dir, env)
        compose("up", "-d")
        second = serving(name)
        assert second != first
        assert_declared(name, operator_dir, network, recipe_tag)
        request(run_client, name, "egress-t18")

        # down takes the tunnel away and leaves the network, which no project owns.
        compose("down")
        assert docker("ps", "-a", "-q", "--filter", f"name={name}$").stdout.strip() == ""
        docker("network", "inspect", network)
    finally:
        remove_recipe(name)


@pytest.mark.parametrize("tool", ["1.29.2", "1.25.0"])
def test_t18_without_the_setting_docker_compose_1x_fails_on_this_engine(tool, network, operator_dir,
                                                                       recipe_tag, compose_v1_image):
    """The control: the setting is what the runs above need, wherever the engine has moved on."""
    server = json.loads(docker("version", "--format", "{{json .Server}}").stdout)
    name = unique("recipe")
    env = {"MTLS_CERT_DIR": "./certs", "MTLS_UPSTREAM_HOST": PROXY_HOST, "MTLS_UPSTREAM_PORT": "8443",
           "MTLS_NETWORK": network, "MTLS_CONTAINER_NAME": name, "MTLS_IMAGE_TAG": recipe_tag}
    write_env(operator_dir, env)
    compose = make_compose(tool, operator_dir, compose_v1_image)
    try:
        if tool == "1.25.0":
            # It asks for API 1.35 with a 2.4 file.
            if api(server["MinAPIVersion"]) <= api("1.35"):
                pytest.skip(f"this engine still accepts API 1.35 (minimum {server['MinAPIVersion']})")
            failed = compose("up", "-d", check=False)
            assert failed.returncode != 0
            assert "1.35 is too old" in failed.stdout + failed.stderr, failed.stderr
        else:
            # It negotiates the engine's version, and above 1.44 a recreate fails.
            if api(server["ApiVersion"]) <= api("1.44"):
                pytest.skip(f"this engine's API is {server['ApiVersion']}")
            compose("up", "-d")
            env["MTLS_SERVICE_NAME"] = "egress-t18"
            write_env(operator_dir, env)
            failed = compose("up", "-d", check=False)
            assert failed.returncode != 0
            assert "KeyError: 'ContainerConfig'" in failed.stdout + failed.stderr, failed.stderr
            # The old container is left behind under another name, stopped.
            left = docker("ps", "-a", "--filter", f"name=_{name}$", "--format", "{{.Names}}").stdout.split()
            assert len(left) == 1, left
    finally:
        remove_recipe(name)


def test_t18_the_recipes_name_this_version_and_every_variable():
    compose_file = (REPO / "docker-compose.yml").read_text()
    example = (REPO / ".env.example").read_text()
    podman = (REPO / "podman" / "mtls-egress-podman.sh").read_text()
    readme = (REPO / "README.md").read_text()
    assert f"${{MTLS_IMAGE_TAG:-{VERSION}}}" in compose_file
    assert f"\n#MTLS_IMAGE_TAG={VERSION}\n" in example
    assert f"\nDEFAULT_TAG={VERSION}\n" in podman
    tags = re.findall(rf"{re.escape(IMAGE_REPO)}:(\d+\.\d+\.\d+)", readme)
    assert tags and set(tags) == {VERSION}, tags
    # Every variable the file reads is in the example, set or shown with its default.
    used = set(re.findall(r"\$\{(MTLS_[A-Z_]+)", compose_file))
    shown = set(re.findall(r"^#?(MTLS_[A-Z_]+)=", example, re.M))
    assert used and used == shown, (used, shown)
