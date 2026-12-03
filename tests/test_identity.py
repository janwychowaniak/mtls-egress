"""The process identity, the key modes and the hardening: T13 and T16 (SPEC §5, §8)."""
import json

import pytest

from conftest import as_root, docker


def ids(tunnel):
    status = tunnel.exec("cat", "/proc/1/status").stdout
    return {line.split(":")[0]: line.split(":", 1)[1].split() for line in status.splitlines()}


@pytest.mark.parametrize("owner, mode", [("65532:65532", "0400"), ("0:65532", "0440"),
                                         ("0:65532", "0640")])
def test_t13_key_modes_and_the_process_identity(start_proxy, start_tunnel, make_certs_dir,
                                               run_client, upstream_image, owner, mode):
    start_proxy()
    d = make_certs_dir()
    as_root(upstream_image, d, f"chown {owner} /d/client.key && chmod {mode} /d/client.key")
    listing = as_root(upstream_image, d, "stat -c '%u:%g %a' /d/client.key").stdout.strip()
    assert listing == f"{owner} {int(mode)}"
    tunnel = start_tunnel(d)
    code, values, lines = run_client(tunnel, "--path", "/hello")
    assert code == 0, lines
    status = ids(tunnel)
    assert status["Uid"] == ["65532"] * 4 and status["Gid"] == ["65532"] * 4, status
    assert tunnel.exec("cat", "/proc/1/comm").stdout.strip() == "stunnel"


def test_t16_the_hardening(start_proxy, start_tunnel, make_certs_dir, run_client):
    start_proxy()
    tunnel = start_tunnel(make_certs_dir())
    assert run_client(tunnel, "--path", "/hello")[0] == 0

    config = json.loads(docker("inspect", tunnel.name).stdout)[0]["HostConfig"]
    assert config["ReadonlyRootfs"] is True
    assert config["CapDrop"] == ["ALL"]
    assert "no-new-privileges" in config["SecurityOpt"]
    assert list(config["Tmpfs"]) == ["/run/mtls-egress"]

    status = ids(tunnel)
    assert status["CapEff"] == ["0000000000000000"] and status["CapPrm"] == ["0000000000000000"]
    assert status["NoNewPrivs"] == ["1"]

    for path in ("/etc/probe", "/tmp/probe", "/etc/mtls-egress/certs/probe"):
        assert tunnel.exec("touch", path).returncode != 0, path
    assert tunnel.exec("ls", "-A", "/run/mtls-egress").stdout.split() == ["stunnel.conf"]
    assert docker("diff", tunnel.name).stdout == ""
