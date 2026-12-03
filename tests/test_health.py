"""Health and the expiry warning: T09 and T10 (SPEC §7.3, §7.4)."""
import re
import time
from datetime import timedelta

from conftest import docker, wait_for
import pki


def test_t09_an_expired_client_certificate_turns_the_healthcheck_red(certs, start_tunnel,
                                                                    make_certs_dir):
    short = certs.client_ca.issue("client1.example.org", not_after=pki.now() + timedelta(seconds=15))
    tunnel = start_tunnel(make_certs_dir(cert=short.cert_pem, key=short.key_pem),
                          extra=["--health-interval", "1s", "--health-retries", "1",
                                 "--health-start-period", "0s"])
    healthy = tunnel.exec("mtls-egress-health")
    assert healthy.returncode == 0, healthy.stdout
    assert healthy.stdout.startswith("healthy: listening on 8443"), healthy.stdout

    wait_for(lambda: pki.now() > short.cert.not_valid_after_utc + timedelta(seconds=1), timeout=30,
             what="the certificate's expiry")
    red = tunnel.exec("mtls-egress-health")
    assert red.returncode == 1, red.stdout
    assert re.fullmatch(r'unhealthy: client certificate "CN=client1\.example\.org" expired on \S+\n',
                        red.stdout), red.stdout
    # The runtime's own healthcheck, the image's HEALTHCHECK, says the same.
    wait_for(lambda: docker("inspect", "-f", "{{.State.Health.Status}}", tunnel.name)
             .stdout.strip() == "unhealthy", timeout=20, what="the unhealthy state")
    # Dozens of health runs, and none of them opened a connection through the tunnel.
    runs = docker("inspect", "-f", "{{len .State.Health.Log}}", tunnel.name).stdout.strip()
    assert int(runs) >= 1
    assert tunnel.accepted() == []


def test_t10_the_warning_repeats_inside_the_window_and_no_zombie_accumulates(certs, start_tunnel,
                                                                           make_certs_dir):
    # An hour off a whole day, so that the days left do not depend on the second the tunnel starts in.
    soon = certs.client_ca.issue("client1.example.org", not_after=pki.now() + timedelta(days=5, hours=-1))
    tunnel = start_tunnel(make_certs_dir(cert=soon.cert_pem, key=soon.key_pem),
                          env={"MTLS_CERT_WARN_INTERVAL": "2"})
    time.sleep(7)
    warnings = [line for line in tunnel.logs().splitlines() if " mtls-egress warning " in line]
    assert 4 <= len(warnings) <= 5, warnings
    assert all(re.search(r'certificate=client subject="CN=client1\.example\.org" '
                         r'not_after=\S+ days_left=4 window_days=30$', w) for w in warnings), warnings

    # Orphans: a process started by an exec outlives its parent, which leaves it
    # to process 1, stunnel. Control: the orphan's parent is indeed process 1.
    # Its output goes elsewhere, or docker exec would wait for it to close.
    pid = tunnel.exec("sh", "-c", "sleep 2 >/dev/null 2>&1 </dev/null & echo $!").stdout.strip()
    stat = tunnel.exec("cat", f"/proc/{pid}/stat").stdout
    assert stat.rsplit(")", 1)[1].split()[1] == "1", stat
    for _ in range(3):
        tunnel.exec("sh", "-c", "sleep 1 >/dev/null 2>&1 </dev/null & exit 0")
        tunnel.exec("mtls-egress-health")
    tunnel.exec("mtls-egress-reload")
    time.sleep(3)
    states = tunnel.exec("sh", "-c", "cat /proc/[0-9]*/stat").stdout.splitlines()
    assert states, "no processes read"
    zombies = [s for s in states if s.rsplit(")", 1)[1].split()[0] == "Z"]
    assert zombies == [], zombies


def test_t10_no_warning_outside_the_window(certs, start_tunnel, make_certs_dir):
    soon = certs.client_ca.issue("client1.example.org", not_after=pki.now() + timedelta(days=5))
    tunnel = start_tunnel(make_certs_dir(cert=soon.cert_pem, key=soon.key_pem),
                          env={"MTLS_CERT_WARN_DAYS": "3", "MTLS_CERT_WARN_INTERVAL": "1"})
    time.sleep(3)
    assert " mtls-egress started " in tunnel.logs()
    assert " mtls-egress warning " not in tunnel.logs()


def test_t10_an_expired_ca_certificate_is_warned_about_but_does_not_stop_the_start(
        certs, start_tunnel, make_certs_dir):
    old = pki.Ca("Old Egress CA", not_before=pki.now() - timedelta(days=400),
                 not_after=pki.now() - timedelta(days=3))
    tunnel = start_tunnel(make_certs_dir(ca=certs.upstream_ca.cert_pem + old.cert_pem))
    warnings = [line for line in tunnel.logs().splitlines() if " mtls-egress warning " in line]
    assert len(warnings) == 1, warnings
    assert re.search(r'certificate=ca subject="CN=Old Egress CA" not_after=\S+ days_left=-[34] '
                     r'window_days=30$', warnings[0]), warnings
