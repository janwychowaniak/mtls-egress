"""The concurrency ceiling: T14 (SPEC §9)."""
import re

from conftest import RECIPE_LIMITS, ROOMY, TARGET, docker, logs, unique, wait_for

CEILING = 1000  # stunnel's own limit at 2048 open files
MEMORY_LIMIT = 256 * 1024 * 1024


def cgroup(tunnel, name):
    return tunnel.exec("cat", f"/sys/fs/cgroup/{name}").stdout


def test_t14_the_ceiling_holds_with_the_recipe_limits(upstream_image, network, start_proxy,
                                                      start_tunnel, make_certs_dir, run_client):
    start_proxy()
    tunnel = start_tunnel(make_certs_dir(), extra=RECIPE_LIMITS)
    holder = unique("hold")
    docker("run", "-d", "--name", holder, "--network", network, *ROOMY, upstream_image,
           "python3", "/app/fakeup.py", "hold", "--tunnel", f"{tunnel.name}:8443", "--target", TARGET,
           "--count", str(CEILING + 5), "--request", "/bytes/65536", "--hold", "60")
    try:
        wait_for(lambda: "holding" in logs(holder), timeout=300, interval=1, what="the connections")
        held = logs(holder)
        # Exactly the ceiling is carried, each connection with a request, and the next is refused.
        assert f"established={CEILING}\n" in held, held
        assert re.search(rf"failure=\S+ at={CEILING + 1}\n", held), held
        assert f"requests={CEILING}\n" in held, held
        assert f"Connection rejected: too many clients (>={CEILING})" in tunnel.logs()

        # Nothing is killed, and memory and threads stay well below the limits.
        peak = int(cgroup(tunnel, "memory.peak"))
        events = dict(line.split() for line in cgroup(tunnel, "memory.events").splitlines())
        pids = int(cgroup(tunnel, "pids.current"))
        assert events["oom_kill"] == "0" and events["max"] == "0", events
        assert peak < 0.75 * MEMORY_LIMIT, f"peak {peak / 1048576:.1f} MiB"
        assert CEILING < pids < 1200 - 100, pids
        state = docker("inspect", "-f", "{{.State.Running}} {{.State.OOMKilled}}", tunnel.name).stdout
        assert state.split() == ["true", "false"], state
    finally:
        docker("rm", "-f", holder, check=False)

    # Once they are released, the tunnel carries new requests.
    wait_for(lambda: run_client(tunnel, "--path", "/hello")[0] == 0, timeout=30,
             what="a request after the release")
