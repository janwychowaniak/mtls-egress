"""The diagnostics command: T15 (SPEC §7.5)."""
import pytest

from conftest import CERTS, PROXY_HOST, TARGET_TLS, docker, unique

UP = f"upstream {PROXY_HOST}:8443"
STAGE_1 = "[1/5] tunnel 127.0.0.1:8443 accepts connections"
STAGE_2 = (f'[2/5] {UP}: TLSv1.3, certificate "CN={PROXY_HOST}" issued by "CN=Example Egress CA", '
           "client certificate accepted")
STAGE_3 = f"[3/5] CONNECT {TARGET_TLS}: HTTP/1.1 200 Connection established"
STAGE_4 = '[4/5] target.example.org presents "CN=target.example.org" issued by "CN=Example Inspection CA" (not verified)'


def diag(tunnel, *args):
    """mtls-egress-diag with docker exec in the tunnel's container."""
    result = tunnel.exec("mtls-egress-diag", *args)
    return result.returncode, result.stdout.splitlines(), result.stderr


def one_off(image, network, certs_dir, *args):
    """mtls-egress-diag as a container of its own on the tunnel's network."""
    result = docker("run", "--rm", "--name", unique("diag"), "--network", network,
                    "-v", f"{certs_dir}:{CERTS}:ro", "-e", f"MTLS_UPSTREAM_HOST={PROXY_HOST}",
                    "-e", "MTLS_UPSTREAM_PORT=8443", image, "mtls-egress-diag", *args, check=False)
    return result.returncode, result.stdout.splitlines(), result.stderr


def test_t15_every_stage_passes(start_proxy, start_tunnel, make_certs_dir):
    start_proxy()
    tunnel = start_tunnel(make_certs_dir())
    code, lines, err = diag(tunnel, f"https://{TARGET_TLS}/hello")
    assert (code, lines) == (0, [STAGE_1, STAGE_2, STAGE_3, STAGE_4,
                                 f"[5/5] GET https://{TARGET_TLS}/hello: HTTP 200"]), err


def test_t15_with_the_tunnel_down_stage_2_still_reports_the_upstream_leg(
        image, network, start_proxy, start_tunnel, make_certs_dir):
    start_proxy()
    d = make_certs_dir()
    tunnel = start_tunnel(d)
    code, lines, err = one_off(image, network, d, "--tunnel", f"{tunnel.name}:8443", f"https://{TARGET_TLS}/")
    assert code == 0, (lines, err)  # control: the one-off container passes while the tunnel runs
    docker("stop", tunnel.name)
    code, lines, err = one_off(image, network, d, "--tunnel", f"{tunnel.name}:8443", f"https://{TARGET_TLS}/")
    assert code == 21, (lines, err)
    assert lines[0].startswith(f"[1/5] tunnel {tunnel.name}:8443: failed: "), lines
    assert lines[1] == STAGE_2 and len(lines) == 2, lines


@pytest.mark.parametrize("cert, reason", [
    ("server-other", "hostname mismatch"),
    ("server-foreign", "unable to get local issuer certificate"),
])
def test_t15_stage_2_refuses_the_upstream(start_proxy, start_tunnel, make_certs_dir, cert, reason):
    start_proxy(cert=cert)
    tunnel = start_tunnel(make_certs_dir())
    code, lines, err = diag(tunnel, f"https://{TARGET_TLS}/")
    assert (code, lines) == (22, [STAGE_1, f"[2/5] {UP}: failed: {reason}"]), err


def test_t15_stage_2_sees_a_client_certificate_refused_after_the_tls_1_3_handshake(
        certs, start_proxy, start_tunnel, make_certs_dir):
    start_proxy()
    stranger = certs.client_stranger
    tunnel = start_tunnel(make_certs_dir(cert=stranger.cert_pem, key=stranger.key_pem))
    code, lines, err = diag(tunnel, f"https://{TARGET_TLS}/")
    assert code == 22 and lines[0] == STAGE_1, (lines, err)
    assert lines[1].startswith(f"[2/5] {UP}: failed: ") and " alert " in lines[1], lines


def test_t15_stage_2_starts_with_the_file_checks(certs, image, network, start_proxy, start_tunnel,
                                                 make_certs_dir):
    import pki
    start_proxy()
    tunnel = start_tunnel(make_certs_dir())
    bad = make_certs_dir(key=pki.key_pem(pki.new_key()))
    code, lines, err = one_off(image, network, bad, "--tunnel", f"{tunnel.name}:8443", f"https://{TARGET_TLS}/")
    assert code == 22, (lines, err)
    assert lines[1] == (f"[2/5] {UP}: failed: client key {CERTS}/client.key does not match "
                        'the client certificate "CN=client1.example.org"'), lines


def test_t15_stage_3_tells_a_refusal_from_no_answer(start_proxy, start_tunnel, make_certs_dir):
    start_proxy(deny="target.example.org")
    tunnel = start_tunnel(make_certs_dir())
    code, lines, err = diag(tunnel, f"https://{TARGET_TLS}/")
    assert (code, lines[2:]) == (23, [f"[3/5] CONNECT {TARGET_TLS}: refused: HTTP/1.1 403 Forbidden"]), (lines, err)


def test_t15_stage_3_without_an_answer(start_proxy, start_tunnel, make_certs_dir):
    start_proxy(hangup="target.example.org")
    tunnel = start_tunnel(make_certs_dir())
    code, lines, err = diag(tunnel, f"https://{TARGET_TLS}/")
    assert code == 24 and len(lines) == 3, (lines, err)
    assert lines[2].startswith(f"[3/5] CONNECT {TARGET_TLS}: failed: "), lines


def test_t15_stage_4_without_tls_at_the_target(start_proxy, start_tunnel, make_certs_dir):
    start_proxy()
    tunnel = start_tunnel(make_certs_dir())
    code, lines, err = diag(tunnel, "https://target.example.org:8080/")
    assert code == 25 and len(lines) == 4, (lines, err)
    assert lines[2] == "[3/5] CONNECT target.example.org:8080: HTTP/1.1 200 Connection established"
    assert lines[3].startswith("[4/5] target.example.org: failed: "), lines


def test_t15_stage_5_without_an_http_answer(start_proxy, start_tunnel, make_certs_dir):
    start_proxy()
    tunnel = start_tunnel(make_certs_dir())
    code, lines, err = diag(tunnel, "https://target.example.org:8445/")
    assert code == 26 and len(lines) == 5, (lines, err)
    assert lines[3] == STAGE_4, lines
    assert lines[4].startswith("[5/5] GET https://target.example.org:8445/: failed: "), lines


@pytest.mark.parametrize("args", [(), ("http://target.example.org/",), ("--tunnel",),
                                  ("--tunnel", "host:99999", "https://target.example.org/"),
                                  ("https://target.example.org:0/",)])
def test_t15_usage_errors(start_tunnel, make_certs_dir, args):
    tunnel = start_tunnel(make_certs_dir())
    code, lines, err = diag(tunnel, *args)
    assert (code, lines) == (2, []), err
    assert err.startswith("usage: mtls-egress-diag "), err
