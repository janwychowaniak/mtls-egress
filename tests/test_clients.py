"""The record of clients: T17 (SPEC §7.6)."""
import re

from conftest import TARGET, TARGET_TLS, docker, logs, unique, wait_for

LINE = re.compile(r"^(\S+) (\d+) (\d{4}\.\d\d\.\d\d \d\d:\d\d:\d\d) (\d{4}\.\d\d\.\d\d \d\d:\d\d:\d\d) (\S+)$")


def test_t17_the_clients_command_counts_resolves_and_marks_the_diagnostics(
        upstream_image, network, start_proxy, start_tunnel, make_certs_dir, run_client):
    start_proxy()
    tunnel = start_tunnel(make_certs_dir())

    # A client that stays, so that its address still has a name; it makes two requests.
    stays = unique("client")
    command = (f"python3 /app/fakeup.py client --tunnel {tunnel.name}:8443 --target {TARGET} --path /hello"
               " && python3 /app/fakeup.py client --tunnel {t}:8443 --target {g} --path /hello"
               " && sleep 120").replace("{t}", tunnel.name).replace("{g}", TARGET)
    docker("run", "-d", "--name", stays, "--network", network, upstream_image, "sh", "-c", command)
    wait_for(lambda: logs(stays).count("response=200 ") == 2, what="the staying client's requests")
    stays_ip = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                      stays).stdout.strip()
    # A client that is gone by the time the record is read.
    code, values, lines = run_client(tunnel, "--path", "/hello")
    assert code == 0, lines
    gone_ip = values["local"][0].split(":")[0]
    # The diagnostics, run with exec: their connections come from 127.0.0.1.
    assert tunnel.exec("mtls-egress-diag", f"https://{TARGET_TLS}/").returncode == 0

    record = docker("exec", "-i", tunnel.name, "mtls-egress-clients", input=logs(tunnel.name))
    rows = {}
    for line in record.stdout.splitlines():
        match = LINE.match(line)
        assert match, line
        rows[match.group(1)] = match.groups()
    try:
        assert rows[stays_ip][1] == "2" and rows[stays_ip][4] == f"{stays}.{network}", rows
        assert rows[gone_ip][1] == "1" and rows[gone_ip][4] == "-", rows
        assert int(rows["127.0.0.1"][1]) >= 2 and rows["127.0.0.1"][4] == "(diagnostics)", rows
        assert set(rows) == {stays_ip, gone_ip, "127.0.0.1"}, rows
        # Sorted by address, and every count matches the record's lines.
        assert list(rows) == sorted(rows, key=lambda a: tuple(int(x) for x in a.split("."))), rows
        accepted = re.findall(r"accepted connection from ([0-9.]+):\d+", logs(tunnel.name))
        assert {a: str(accepted.count(a)) for a in set(accepted)} == {a: r[1] for a, r in rows.items()}
    finally:
        docker("rm", "-f", stays, check=False)
