"""Certificate files in other forms: T19 and T20 (SPEC §7.1, §7.4)."""
import os
import re
import time
from datetime import timedelta

import pytest

import pki
from conftest import (CERTS, HARDENING, PROXY_HOST, Tunnel, docker, listening, logs, unique,
                      wait_for, write_file)

FIELD = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
DIRECT_CONF = "/etc/mtls-egress-direct/stunnel.conf"


def crlf(pem):
    return pem.replace(b"\n", b"\r\n")


def replace(path, data):
    """Write and rename, as editors and tools do."""
    tmp = path.with_name(path.name + ".new")
    tmp.write_bytes(data)
    tmp.chmod(0o644)
    os.replace(tmp, path)


def ok(result):
    code, values, lines = result
    assert code == 0 and values["response"][0].startswith("200 "), lines


def openssl(image, *args, data):
    """openssl of the image under test, on PEM given on standard input."""
    return docker("run", "--rm", "-i", image, "openssl", *args, input=data.decode()).stdout.encode()


# --- T19: the checks agree with stunnel on the forms of a CA file -------------

NOT_PEM = "does not parse as a PEM certificate"
NO_PLAIN = "holds no plain CERTIFICATE block (stunnel does not load a TRUSTED CERTIFICATE alone)"
FORMS = {  # form -> (the check's verdict, its message when it refuses, stunnel's own verdict)
    "lf": ("accept", None, "accept"),
    "crlf": ("accept", None, "accept"),
    "several-crlf": ("accept", None, "accept"),
    "text-around": ("accept", None, "accept"),
    "plain-and-trusted": ("accept", None, "accept"),
    "trusted": ("refuse", NO_PLAIN, "refuse"),
    "no-certificate": ("refuse", NOT_PEM, "refuse"),
    # stunnel starts with this one and then fails every connection: the very
    # failure the check is there to prevent, so the check refuses.
    "broken-block": ("refuse", NOT_PEM, "listens-but-fails"),
}


def ca_file(form, certs, image):
    ca = certs.upstream_ca.cert_pem
    if form == "lf":
        return ca
    if form == "crlf":
        return crlf(ca)
    if form == "several-crlf":
        return crlf(ca + certs.foreign_ca.cert_pem + certs.client_ca.cert_pem)
    if form == "text-around":  # as openssl x509 -text writes it, and words after
        return openssl(image, "x509", "-text", data=ca) + b"words after the block\n"
    if form == "trusted":  # -----BEGIN TRUSTED CERTIFICATE-----
        return openssl(image, "x509", "-trustout", data=ca)
    if form == "plain-and-trusted":
        return ca + openssl(image, "x509", "-trustout", data=certs.foreign_ca.cert_pem)
    if form == "broken-block":
        return ca + b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    return b"no certificate here\n"


@pytest.fixture(scope="module")
def direct_conf(image, tmp_path_factory):
    """The configuration the entrypoint writes, for stunnel run on its own."""
    certs_dir = tmp_path_factory.mktemp("conf-certs")
    certs_dir.chmod(0o755)
    run = pki.Ca("Conf CA")
    leaf = run.issue("conf.example.org")
    for name, data in (("ca.crt", run.cert_pem), ("client.crt", leaf.cert_pem),
                       ("client.key", leaf.key_pem)):
        write_file(certs_dir / name, data)
    name = unique("conf")
    docker("run", "-d", "--name", name, *HARDENING, "-v", f"{certs_dir}:{CERTS}:ro",
           "-e", f"MTLS_UPSTREAM_HOST={PROXY_HOST}", "-e", "MTLS_UPSTREAM_PORT=8443", image)
    try:
        wait_for(lambda: " mtls-egress started " in logs(name), what="the configuration")
        conf = docker("exec", name, "cat", "/run/mtls-egress/stunnel.conf").stdout
    finally:
        docker("rm", "-f", name, check=False)
    d = tmp_path_factory.mktemp("direct-conf")
    d.chmod(0o755)
    write_file(d / "stunnel.conf", conf.encode())
    return d


def verdict(name, run_client):
    """accept: the container listens and carries a request; refuse: it stops."""
    def settled():
        running, code = docker("inspect", "-f", "{{.State.Running}} {{.State.ExitCode}}",
                               name).stdout.split()
        if running == "false":
            return ("refuse", int(code))
        return ("listening", None) if listening(name, 8443) else None

    state = wait_for(settled, timeout=30, what=f"{name} to listen or stop")
    if state[0] == "refuse":
        return state
    code, _, _ = run_client(Tunnel(name), "--path", "/hello")
    return ("accept", None) if code == 0 else ("listens-but-fails", code)


@pytest.mark.parametrize("form", list(FORMS))
def test_t19_the_checks_agree_with_stunnel_on_the_forms_of_a_ca_file(
        form, certs, image, network, direct_conf, start_proxy, make_certs_dir, run_client):
    start_proxy()
    d = make_certs_dir(ca=ca_file(form, certs, image))
    theirs_name, ours_name = unique("direct"), unique("ours")
    try:
        docker("run", "-d", "--name", theirs_name, "--network", network, *HARDENING,
               "-v", f"{d}:{CERTS}:ro", "-v", f"{direct_conf}:{os.path.dirname(DIRECT_CONF)}:ro",
               image, "stunnel", DIRECT_CONF)
        theirs = verdict(theirs_name, run_client)
        docker("run", "-d", "--name", ours_name, "--network", network, *HARDENING,
               "-v", f"{d}:{CERTS}:ro", "-e", f"MTLS_UPSTREAM_HOST={PROXY_HOST}",
               "-e", "MTLS_UPSTREAM_PORT=8443", image)
        ours = verdict(ours_name, run_client)
        evidence = (ours, theirs, logs(ours_name)[-400:], logs(theirs_name)[-400:])
        # The property: the check never accepts a file that stunnel then refuses
        # or cannot use; where they differ, the check is the one that refuses.
        assert not (ours[0] == "accept" and theirs[0] != "accept"), evidence
        verdict_ours, message, verdict_theirs = FORMS[form]
        assert (ours[0], theirs[0]) == (verdict_ours, verdict_theirs), evidence
        if ours[0] == "refuse":
            assert ours[1] == 14, evidence
            assert f"mtls-egress error: CA file {CERTS}/ca.crt {message}\n" in logs(ours_name), evidence
    finally:
        docker("rm", "-f", theirs_name, ours_name, check=False)


# --- T20: CRLF line endings ---------------------------------------------------

def test_t20_crlf_files_start_and_carry_requests(certs, start_proxy, start_tunnel, make_certs_dir,
                                                run_client):
    start_proxy()
    tunnel = start_tunnel(make_certs_dir(ca=crlf(certs.upstream_ca.cert_pem),
                                         cert=crlf(certs.client.cert_pem),
                                         key=crlf(certs.client.key_pem)))
    assert " mtls-egress started " in tunnel.logs()
    ok(run_client(tunnel, "--path", "/hello"))


def test_t20_a_reload_to_a_crlf_ca_file(certs, start_proxy, start_tunnel, make_certs_dir,
                                        run_client):
    start_proxy()
    d = make_certs_dir()
    tunnel = start_tunnel(d)
    replace(d / "ca.crt", crlf(certs.upstream_ca.cert_pem))
    reload = tunnel.exec("mtls-egress-reload")
    assert reload.returncode == 0, (reload.stdout, reload.stderr)
    assert " mtls-egress reload sent " in reload.stdout
    wait_for(lambda: run_client(tunnel, "--path", "/hello")[0] == 0, what="a request after the reload")


def test_t20_a_crlf_client_certificate_inside_the_window_is_warned_about(certs, start_tunnel,
                                                                        make_certs_dir):
    soon = certs.client_ca.issue("client1.example.org",
                                 not_after=pki.now() + timedelta(days=10, hours=-1))
    tunnel = start_tunnel(make_certs_dir(cert=crlf(soon.cert_pem), key=soon.key_pem),
                          env={"MTLS_CERT_WARN_INTERVAL": "2"})
    time.sleep(3)
    warnings = [line for line in tunnel.logs().splitlines() if " mtls-egress warning " in line]
    assert len(warnings) >= 2, tunnel.logs()
    assert all(re.search(r'certificate=client subject="CN=client1\.example\.org" '
                         r'not_after=\S+ days_left=9 window_days=30$', w) for w in warnings), warnings


def test_t20_several_crlf_certificates_are_counted_and_each_is_warned_about(
        certs, start_proxy, start_tunnel, make_certs_dir, run_client):
    in_5 = pki.Ca("Old Egress CA", not_after=pki.now() + timedelta(days=5, hours=-1))
    in_12 = pki.Ca("Older Egress CA", not_after=pki.now() + timedelta(days=12, hours=-1))
    start_proxy()
    tunnel = start_tunnel(make_certs_dir(
        ca=crlf(certs.upstream_ca.cert_pem + in_5.cert_pem + in_12.cert_pem)))
    log = tunnel.logs().splitlines()
    started = [line for line in log if " mtls-egress started " in line]
    assert len(started) == 1, log
    values = {k: v.strip('"') for k, v in FIELD.findall(started[0].split(" mtls-egress started ")[1])}
    assert values["ca_count"] == "3"
    assert values["ca_subject"] == "CN=Example Egress CA"
    assert values["ca_sha256"] == pki.sha256_colon(certs.upstream_ca.cert)
    warnings = [line.split(" mtls-egress warning ")[1] for line in log if " mtls-egress warning " in line]
    assert [re.sub(r"not_after=\S+ ", "", w) for w in warnings] == [
        'certificate=ca subject="CN=Old Egress CA" days_left=4 window_days=30',
        'certificate=ca subject="CN=Older Egress CA" days_left=11 window_days=30',
    ], warnings
    ok(run_client(tunnel, "--path", "/hello"))
