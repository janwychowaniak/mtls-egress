"""The tunnel's behaviour against the fake upstream: T01-T06 and T12 (SPEC §12)."""
import re
import time

from conftest import docker, logs


def ok(code, values, lines):
    assert code == 0, lines
    assert values["connect"] == ["HTTP/1.1 200 Connection established"], lines
    assert values["response"][0].startswith("200 "), lines


def refused(code, values, lines):
    assert code != 0, lines
    assert values["connect"][0].startswith("failed"), lines


def test_t01_a_request_passes_and_the_record_names_the_client(start_proxy, start_tunnel,
                                                             make_certs_dir, run_client):
    start_proxy()
    tunnel = start_tunnel(make_certs_dir())
    code, values, lines = run_client(tunnel, "--path", "/hello")
    ok(code, values, lines)
    assert "body=hello from target" in values["response"][0]
    assert {"service": "egress", "addr": values["local"][0]} in tunnel.accepted()


def test_t02_a_normal_connection_leaves_no_error_line(start_proxy, start_tunnel, make_certs_dir,
                                                     run_client):
    start_proxy()
    tunnel = start_tunnel(make_certs_dir())  # a fresh tunnel: its first handshake is a full one
    ok(*run_client(tunnel, "--path", "/hello"))
    time.sleep(1)  # let stunnel log the connection's end
    log = tunnel.logs()
    assert tunnel.accepted(), log  # control: the connection was logged
    assert "Connection closed" in log, log
    assert re.findall(r"LOG[0-3]\[[^]]*\]: .*", log) == [], log


def test_t03_a_half_closing_client_gets_the_whole_response(start_proxy, start_tunnel,
                                                          make_certs_dir, run_client):
    start_proxy()
    tunnel = start_tunnel(make_certs_dir())
    code, values, lines = run_client(tunnel, "--path", "/bytes/1048576", "--half-close")
    assert code == 0, lines
    assert values["response"] == ["200 bytes=1048576"], lines


def test_t04_an_upstream_certificate_for_another_name_is_refused(start_proxy, start_tunnel,
                                                                make_certs_dir, run_client):
    proxy = start_proxy(cert="server-other")
    tunnel = start_tunnel(make_certs_dir())
    refused(*run_client(tunnel, "--path", "/hello"))
    assert "connect target" not in logs(proxy)
    assert tunnel.accepted()  # the tunnel did accept; it refused the upstream


def test_t05_a_foreign_ca_is_refused_also_when_planted_in_the_system_bundles(
        certs, start_proxy, start_tunnel, make_certs_dir, run_client, upstream_image, tmp_path):
    proxy = start_proxy(cert="server-foreign")

    # The CA file holds the egress CA; the upstream's certificate comes from another one.
    tunnel = start_tunnel(make_certs_dir())
    refused(*run_client(tunnel, "--path", "/hello"))

    # The same, with the foreign CA planted as the image's system trust store: as
    # the bundle file and as a hashed link in the directory.
    planted = tmp_path / "planted"
    planted.mkdir()
    planted.chmod(0o755)
    subject_hash = docker("run", "--rm", "-i", upstream_image, "openssl", "x509", "-noout",
                          "-subject_hash", input=certs.foreign_ca.cert_pem.decode()).stdout.strip()
    for name in ("ca-certificates.crt", f"{subject_hash}.0"):
        (planted / name).write_bytes(certs.foreign_ca.cert_pem)
        (planted / name).chmod(0o644)
    tunnel = start_tunnel(make_certs_dir(), extra=["-v", f"{planted}:/etc/ssl/certs:ro"])
    assert tunnel.exec("grep", "-c", "BEGIN CERTIFICATE", "/etc/ssl/cert.pem").stdout.strip() == "1"
    refused(*run_client(tunnel, "--path", "/hello"))
    assert "connect target" not in logs(proxy)

    # The same certificate passes when its CA is the CA file.
    tunnel = start_tunnel(make_certs_dir(ca=certs.foreign_ca.cert_pem))
    ok(*run_client(tunnel, "--path", "/hello"))


def test_t06_an_upstream_offering_only_tls_below_1_2_is_refused(start_proxy, start_tunnel,
                                                               make_certs_dir, run_client):
    proxy = start_proxy(tls_max="TLSv1.1")
    # Control: the fake proxy does complete TLS 1.1 with a client that allows it.
    probe = docker("exec", proxy, "sh", "-c",
                   "openssl s_client -connect 127.0.0.1:8443 -tls1_1 -cipher DEFAULT:@SECLEVEL=0 "
                   "-cert /pki/client.crt -key /pki/client.key -CAfile /pki/upstream-ca.crt "
                   "</dev/null 2>&1", check=False).stdout
    assert re.search(r"Protocol\s*:\s*TLSv1\.1", probe), probe
    tunnel = start_tunnel(make_certs_dir())
    refused(*run_client(tunnel, "--path", "/hello"))
    assert "connect target" not in logs(proxy)


def test_t12_a_changed_address_behind_the_name_is_followed_without_a_restart(
        start_proxy, start_tunnel, make_certs_dir, run_client):
    first = start_proxy(ident="proxyA")
    tunnel = start_tunnel(make_certs_dir())
    ok(*run_client(tunnel, "--path", "/hello"))
    assert "proxyA connect" in logs(first)

    # The second proxy takes the same name while the first still holds its
    # address, so its address differs; then the first goes.
    second = start_proxy(ident="proxyB")
    address = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
    a = docker("inspect", "-f", address, first).stdout.strip()
    b = docker("inspect", "-f", address, second).stdout.strip()
    assert a and b and a != b
    docker("rm", "-f", first)
    started = docker("inspect", "-f", "{{.State.StartedAt}}", tunnel.name).stdout.strip()

    ok(*run_client(tunnel, "--path", "/hello"))
    assert "proxyB connect" in logs(second)
    assert docker("inspect", "-f", "{{.State.StartedAt}}", tunnel.name).stdout.strip() == started
