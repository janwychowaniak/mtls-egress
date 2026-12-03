"""Startup checks and the start line: T07 and T08 (SPEC §7.1, §7.2)."""
import pathlib
import re
from datetime import datetime, timedelta, timezone

import pytest

import pki
from conftest import CERTS, as_root, docker

CA = f"{CERTS}/ca.crt"
CERT = f"{CERTS}/client.crt"
KEY = f"{CERTS}/client.key"
WHO = "uid 65532 gid 65532"
STAMP = r"\d{4}\.\d{2}\.\d{2} \d{2}:\d{2}:\d{2}"


def expect(result, code, message):
    exit_code, out, err = result
    assert exit_code == code, (exit_code, out, err)
    assert re.fullmatch(rf"{STAMP} mtls-egress error: {message}\n", err), err
    assert "started" not in out


@pytest.mark.parametrize("env, code, message", [
    ({"MTLS_UPSTREAM_HOST": None}, 10, "MTLS_UPSTREAM_HOST is not set"),
    ({"MTLS_UPSTREAM_HOST": ""}, 10, "MTLS_UPSTREAM_HOST is not set"),
    ({"MTLS_UPSTREAM_PORT": None}, 10, "MTLS_UPSTREAM_PORT is not set"),
    ({"MTLS_LISTEN_PORT": "84x3"}, 11, re.escape("MTLS_LISTEN_PORT is not a port number (1-65535): 84x3")),
    ({"MTLS_UPSTREAM_PORT": "65536"}, 11, re.escape("MTLS_UPSTREAM_PORT is not a port number (1-65535): 65536")),
    ({"MTLS_UPSTREAM_PORT": "0"}, 11, re.escape("MTLS_UPSTREAM_PORT is not a port number (1-65535): 0")),
    ({"MTLS_SERVICE_NAME": "two words"}, 11,
     re.escape('MTLS_SERVICE_NAME may hold only letters, digits, ".", "_" and "-", at most 32: two words')),
    ({"MTLS_SERVICE_NAME": "x" * 33}, 11, re.escape("MTLS_SERVICE_NAME may hold only") + ".*"),
    ({"MTLS_CLIENT_CERT": "../client.crt"}, 11,
     re.escape("MTLS_CLIENT_CERT must be a plain file name: ../client.crt")),
    ({"MTLS_CERT_WARN_DAYS": "-1"}, 11, re.escape("MTLS_CERT_WARN_DAYS is not a whole number of days: -1")),
    ({"MTLS_CERT_WARN_INTERVAL": "0"}, 11,
     re.escape("MTLS_CERT_WARN_INTERVAL is not a whole number of seconds above 0: 0")),
    ({"MTLS_UPSTREAM_HOST": "203.0.113.10"}, 12, re.escape("MTLS_UPSTREAM_HOST is not a DNS name: 203.0.113.10")),
    ({"MTLS_UPSTREAM_HOST": "2001:db8::1"}, 12, re.escape("MTLS_UPSTREAM_HOST is not a DNS name: 2001:db8::1")),
    ({"MTLS_UPSTREAM_HOST": "proxy_1.example.net"}, 12,
     re.escape("MTLS_UPSTREAM_HOST is not a DNS name: proxy_1.example.net")),
    ({"MTLS_UPSTREAM_HOST": "proxy.example.net."}, 12,
     re.escape("MTLS_UPSTREAM_HOST is not a DNS name: proxy.example.net.")),
])
def test_t07_parameter_checks(run_tunnel_once, make_certs_dir, env, code, message):
    expect(run_tunnel_once(make_certs_dir(), env=env), code, message)


def test_t07_file_checks(certs, run_tunnel_once, make_certs_dir, upstream_image):
    run = run_tunnel_once
    now = pki.now()

    d = make_certs_dir()
    (d / "ca.crt").unlink()
    expect(run(d), 13, re.escape(f"CA file {CA} cannot be read by {WHO} (no such file)"))

    d = make_certs_dir()
    as_root(upstream_image, d, "chown 0:0 /d/ca.crt && chmod 0600 /d/ca.crt")
    expect(run(d), 13, re.escape(f"CA file {CA} cannot be read by {WHO} (owner 0:0, mode 0600)"))

    d = make_certs_dir()
    as_root(upstream_image, d, "chown 0:0 /d && chmod 0700 /d")
    expect(run(d), 13, re.escape(f"CA file {CA} cannot be read by {WHO} (directory {CERTS} cannot be searched)"))

    expect(run(make_certs_dir(ca=b"not a certificate\n")), 14,
           re.escape(f"CA file {CA} does not parse as a PEM certificate"))
    broken_second = certs.upstream_ca.cert_pem + b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    expect(run(make_certs_dir(ca=broken_second)), 14,
           re.escape(f"CA file {CA} does not parse as a PEM certificate"))

    d = make_certs_dir()
    (d / "client.crt").unlink()
    expect(run(d), 15, re.escape(f"client certificate {CERT} cannot be read by {WHO} (no such file)"))
    expect(run(make_certs_dir(cert=b"garbage\n")), 15,
           re.escape(f"client certificate {CERT} does not parse as a PEM certificate"))

    expired = certs.client_ca.issue("client1.example.org", not_before=now - timedelta(days=10),
                                    not_after=now - timedelta(hours=1))
    expect(run(make_certs_dir(cert=expired.cert_pem, key=expired.key_pem)), 16,
           re.escape('client certificate "CN=client1.example.org" expired on ') + r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
    early = certs.client_ca.issue("client1.example.org", not_before=now + timedelta(days=1),
                                  not_after=now + timedelta(days=30))
    expect(run(make_certs_dir(cert=early.cert_pem, key=early.key_pem)), 16,
           re.escape('client certificate "CN=client1.example.org" is not valid before ') + r"\S+")

    d = make_certs_dir()
    as_root(upstream_image, d, "chown 0:0 /d/client.key && chmod 0600 /d/client.key")
    expect(run(d), 17, re.escape(f"client key {KEY} cannot be read by {WHO} (owner 0:0, mode 0600)"))

    encrypted = pki.key_pem(certs.client.key, password=b"secret")
    expect(run(make_certs_dir(key=encrypted)), 18,
           re.escape(f"client key {KEY} does not parse as an unencrypted private key"))
    expect(run(make_certs_dir(key=b"garbage\n")), 18,
           re.escape(f"client key {KEY} does not parse as an unencrypted private key"))

    expect(run(make_certs_dir(key=pki.key_pem(pki.new_key()))), 19,
           re.escape(f'client key {KEY} does not match the client certificate "CN=client1.example.org"'))


def test_t07_no_tmpfs_under_a_read_only_root(run_tunnel_once, make_certs_dir):
    result = run_tunnel_once(make_certs_dir(), hardening=False, extra=["--read-only"])
    expect(result, 20, re.escape("cannot write /run/mtls-egress: with a read-only root, mount a tmpfs there"))


def test_t07_every_attempt_under_a_restart_policy_prints_the_same_line(image, network, make_certs_dir):
    from conftest import logs, unique, wait_for
    name = unique("restart")
    docker("run", "-d", "--name", name, "--network", network, "--restart", "on-failure:3",
           "-v", f"{make_certs_dir()}:{CERTS}:ro", "-e", "MTLS_UPSTREAM_PORT=8443", image)
    try:
        wait_for(lambda: docker("inspect", "-f", "{{.State.Running}} {{.RestartCount}}", name)
                 .stdout.split() == ["false", "3"], timeout=60, what="three restarts")
        lines = [line for line in logs(name).splitlines() if "mtls-egress error" in line]
        assert len(lines) == 4, lines
        assert {line.split(" ", 2)[2] for line in lines} == {"mtls-egress error: MTLS_UPSTREAM_HOST is not set"}
    finally:
        docker("rm", "-f", name, check=False)


def test_t21_a_stop_during_the_checks_ends_at_once(certs, image, network, make_certs_dir):
    """Until it execs stunnel, the entrypoint's shell is process 1 (SPEC §7.4). A stop then ends
    at once with exit code 0, as a stop of stunnel does, instead of waiting for the timeout."""
    import time
    from conftest import HARDENING, PROXY_HOST, logs, unique, wait_for
    # Sixty more CA certificates keep the shell busy for seconds: the start reads each of them.
    many = b"".join(pki.Ca(f"Example Extra CA {i}").cert_pem for i in range(60))
    name = unique("stop")
    docker("run", "-d", "--name", name, "--network", network, *HARDENING,
           "-v", f"{make_certs_dir(ca=certs.upstream_ca.cert_pem + many)}:{CERTS}:ro",
           "-e", f"MTLS_UPSTREAM_HOST={PROXY_HOST}", "-e", "MTLS_UPSTREAM_PORT=8443", image)
    try:
        wait_for(lambda: docker("exec", name, "cat", "/proc/1/comm", check=False).stdout.strip()
                 == "mtls-egress-ent", timeout=10, interval=0.05, what="the entrypoint as process 1")
        began = time.monotonic()
        docker("stop", "-t", "10", name)
        took = time.monotonic() - began
        code = docker("inspect", "-f", "{{.State.ExitCode}}", name).stdout.strip()
        assert took < 3 and code == "0", (took, code)
        # stunnel never ran: none of its lines, which all carry the level of O7's line.
        assert not re.search(r"LOG\d\[", logs(name)), logs(name)
    finally:
        docker("rm", "-f", name, check=False)


FIELD = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')


def test_t08_the_start_line_carries_every_field(certs, image, start_tunnel, make_certs_dir):
    ca_file = certs.upstream_ca.cert_pem + certs.foreign_ca.cert_pem  # two certificates
    tunnel = start_tunnel(make_certs_dir(ca=ca_file), env={"MTLS_SERVICE_NAME": "egress-test",
                                                           "MTLS_LISTEN_PORT": "8443"})
    lines = [line for line in tunnel.logs().splitlines() if " mtls-egress started " in line]
    assert len(lines) == 1, tunnel.logs()
    stamp, fields = lines[0].split(" mtls-egress started ")
    started = datetime.strptime(stamp, "%Y.%m.%d %H:%M:%S").replace(tzinfo=timezone.utc)
    values = {key: value.strip('"') for key, value in FIELD.findall(fields)}

    versions = docker("run", "--rm", "--entrypoint", "stunnel", image, "-version", check=False)
    text = versions.stdout + versions.stderr
    not_after = certs.client.cert.not_valid_after_utc
    assert values == {
        "version": pathlib.Path("VERSION").read_text().strip(),
        "stunnel": re.search(r"^stunnel ([0-9.]+) ", text, re.M).group(1),
        "openssl": re.search(r"^Running +with OpenSSL (\S+)", text, re.M).group(1),
        "upstream": "proxy.example.net:8443",
        "listen": "8443",
        "service": "egress-test",
        "cert_subject": "CN=client1.example.org",
        "cert_not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cert_days_left": str((not_after - started).days),
        "ca_subject": "CN=Example Egress CA",
        "ca_not_after": certs.upstream_ca.cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ca_sha256": pki.sha256_colon(certs.upstream_ca.cert),
        "ca_count": "2",
    }
    assert lines[0] == tunnel.logs().splitlines()[0]  # the first line of the container's log
