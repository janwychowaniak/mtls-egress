"""Rotation: T11 (SPEC §6)."""
import os
import re

from conftest import docker, listening, logs, unique, wait_for


def replace(path, data):
    """Write and rename, as editors and tools do."""
    tmp = path.with_name(path.name + ".new")
    tmp.write_bytes(data)
    tmp.chmod(0o644)
    os.replace(tmp, path)


def accepted_clients(proxy):
    return re.findall(r"Certificate accepted at depth=0: CN=(\S+)", logs(proxy))


def test_t11_reload_switches_new_connections_and_keeps_open_ones(certs, start_proxy, start_tunnel,
                                                                make_certs_dir, run_client):
    proxy = start_proxy()
    d = make_certs_dir()
    tunnel = start_tunnel(d)

    # An open connection, holding between two requests.
    holder = unique("holder")
    run_client(tunnel, "--path", "/hello", "--path", "/hello", "--pause", "8", detach=True, name=holder)
    wait_for(lambda: "paused" in logs(holder), what="the first response on the open connection")
    assert accepted_clients(proxy) == ["client1.example.org"]

    replace(d / "client.crt", certs.client2.cert_pem)
    replace(d / "client.key", certs.client2.key_pem)
    reload = tunnel.exec("mtls-egress-reload")
    assert reload.returncode == 0, (reload.stdout, reload.stderr)
    assert 'reload sent cert_subject="CN=client2.example.org"' in reload.stdout

    wait_for(lambda: run_client(tunnel, "--path", "/hello")[0] == 0, what="a connection after the reload")
    assert accepted_clients(proxy)[-1] == "client2.example.org"

    # The open connection survived: its second request is answered.
    wait_for(lambda: docker("inspect", "-f", "{{.State.Running}}", holder).stdout.strip() == "false",
             timeout=30, what="the open connection's second request")
    held = logs(holder)
    assert docker("inspect", "-f", "{{.State.ExitCode}}", holder).stdout.strip() == "0", held
    assert held.count("response=200 ") == 2, held
    docker("rm", "-f", holder)

    # A bad file is refused, and the running configuration stays.
    replace(d / "client.crt", b"not a certificate\n")
    refused = tunnel.exec("mtls-egress-reload")
    assert refused.returncode == 15, (refused.stdout, refused.stderr)
    assert "client certificate /etc/mtls-egress/certs/client.crt does not parse as a PEM certificate" \
        in refused.stderr
    # A resumed TLS session sends no certificate, so the proxy restarts first:
    # with its session cache gone, the next handshake is a full one.
    docker("restart", proxy)
    wait_for(lambda: listening(proxy, 8443), what="the restarted proxy")
    before = len(accepted_clients(proxy))
    assert run_client(tunnel, "--path", "/hello")[0] == 0
    assert accepted_clients(proxy)[before:] == ["client2.example.org"]
