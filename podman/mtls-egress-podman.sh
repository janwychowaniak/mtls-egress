#!/bin/sh
# mtls-egress under rootless Podman (README: "Rootless Podman").
#
#   podman/mtls-egress-podman.sh [ENV_FILE]
#
# It reads the variables of docker-compose.yml from ENV_FILE, by default .env
# in the current directory, the way docker-compose 1.25.0 reads .env; a
# variable set in the environment wins, as it does for Compose. Run it as the
# user who owns the tunnel. Running it again is safe, and it is the upgrade
# path: with a new MTLS_IMAGE_TAG it recreates the container and its unit.
#
# Before it touches the running tunnel, it makes sure that lingering is on,
# that the image is present and that the network exists. It then stops the
# unit, keeps the unit's file aside, creates the container, writes a systemd
# user unit from it with `podman generate systemd --new` (quadlets start at
# Podman 4.4), and starts it. The new unit counts as started once it is active
# and its container still runs 10 seconds later. When a step after the stop
# fails, the old file goes back and the old unit starts again, on the image it
# had, which is still in local storage.
set -eu

DEFAULT_TAG=0.1.0
IMAGE_REPO=ghcr.io/janwychowaniak/mtls-egress
SETTLE=10

say() { printf 'mtls-egress-podman: %s\n' "$*"; }
fail() {
    printf 'mtls-egress-podman: %s\n' "$*" >&2
    exit 1
}
usage() {
    echo "usage: mtls-egress-podman.sh [ENV_FILE]" >&2
    exit 2
}

# read_env FILE: blank lines and lines that start with # are skipped, and the
# value is everything after the first "=", quotes included. A name with
# whitespace in it, `export NAME=` among them, stops the script, as it stops
# docker-compose 1.25.0. Only MTLS_* names are taken (COMPOSE_* are Compose's
# own), and a name set in the environment keeps its value.
read_env() {
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line#"${line%%[![:space:]]*}"}
        line=${line%"${line##*[![:space:]]}"}
        case $line in '' | '#'*) continue ;; esac
        case $line in *=*) ;; *) fail "$1: not a NAME=value line: $line" ;; esac
        name=${line%%=*}
        case $name in *[[:space:]]*) fail "$1: a variable name may not contain whitespace: $name" ;; esac
        case $name in MTLS_*) ;; *) continue ;; esac
        case $name in *[!A-Z0-9_]*) fail "$1: not a variable name: $name" ;; esac
        eval "before=\${$name+set}"
        # shellcheck disable=SC2154 # set by the eval above
        [ "$before" = set ] || eval "$name=\${line#*=}"
    done <"$1"
}

[ "$#" -le 1 ] || usage
case ${1:-} in -*) usage ;; esac
env_file=${1:-.env}
if [ -f "$env_file" ]; then
    read_env "$env_file"
elif [ "$#" -eq 1 ]; then
    fail "no such file: $env_file"
fi

[ "$(id -u)" -ne 0 ] || fail "run it as the user who owns the tunnel, not as root"
for tool in podman systemctl loginctl; do
    command -v "$tool" >/dev/null || fail "$tool is not installed"
done
for var in MTLS_CERT_DIR MTLS_UPSTREAM_HOST MTLS_UPSTREAM_PORT; do
    eval "value=\${$var:-}"
    # shellcheck disable=SC2154 # set by the eval above
    [ -n "$value" ] || fail "set $var in $env_file or in the environment (see .env.example)"
done

# A relative directory starts at the directory of the file, as under Compose.
case $MTLS_CERT_DIR in
    /*) cert_dir=$MTLS_CERT_DIR ;;
    *) cert_dir=$(dirname -- "$env_file")/$MTLS_CERT_DIR ;;
esac
cert_dir=$(cd -- "$cert_dir" 2>/dev/null && pwd) || fail "MTLS_CERT_DIR is not a directory: $MTLS_CERT_DIR"

network=${MTLS_NETWORK:-mtls-egress}
name=${MTLS_CONTAINER_NAME:-mtls-egress}
case $name in
    [!A-Za-z0-9]* | *[!A-Za-z0-9_.-]*) fail "MTLS_CONTAINER_NAME is not a container name: $name" ;;
esac
image=$IMAGE_REPO:${MTLS_IMAGE_TAG:-$DEFAULT_TAG}
unit=container-$name.service
unit_dir=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
unit_file=$unit_dir/$unit
kept=$unit_file.previous
user=$(id -un)
# systemctl --user and Podman need it, also without a login session (sudo -u, su).
XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
export XDG_RUNTIME_DIR

# --- Before the running tunnel is touched.

# Without lingering the user's systemd, and with it the unit, would not come back after a reboot.
if ! loginctl show-user "$user" --property=Linger 2>/dev/null | grep -qx 'Linger=yes'; then
    loginctl enable-linger "$user" ||
        fail "lingering is off for $user, and $user may not turn it on: an administrator runs" \
            "\`loginctl enable-linger $user\`, then run this again; the running tunnel was not touched"
    say "lingering is on for $user"
fi
tries=0
until systemctl --user show-environment >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -le 10 ] ||
        fail "cannot reach the systemd of $user (XDG_RUNTIME_DIR=$XDG_RUNTIME_DIR); the running tunnel was not touched"
    sleep 1
done

if ! podman image exists "$image"; then
    say "pulling $image"
    podman pull "$image" >/dev/null ||
        fail "cannot get $image: check MTLS_IMAGE_TAG, or on a host without the registry load the" \
            "release's archive first (podman load -i mtls-egress-<version>.tar.gz); the running tunnel was not touched"
fi

if ! podman network exists "$network"; then
    podman network create "$network" >/dev/null ||
        fail "cannot create the network $network; the running tunnel was not touched"
    say "network $network created"
fi
# Clients reach the tunnel by name: netavark needs aardvark-dns, CNI the dnsname plugin.
[ "$(podman network inspect --format '{{.DNSEnabled}}' "$network" 2>/dev/null)" = true ] ||
    fail "the network $network resolves no container names, so clients could not reach the tunnel" \
        "by name (netavark needs aardvark-dns, CNI the dnsname plugin); the running tunnel was not touched"

# --- From here on, a failure puts the previous unit back.

was_active=no
if systemctl --user is-active --quiet "$unit"; then
    was_active=yes
fi
new_unit=
restore() {
    say "the new unit is not running (its log: journalctl --user -u $unit)"
    systemctl --user stop "$unit" >/dev/null 2>&1 || true
    podman rm --force --ignore "$name" >/dev/null 2>&1 || true
    [ -z "$new_unit" ] || rm -f "$new_unit"
    if [ -f "$kept" ]; then
        mv -f "$kept" "$unit_file" || say "cannot put $kept back as $unit_file"
        systemctl --user daemon-reload || true
        # The new unit's restarts may have used up systemd's start limit for this name.
        systemctl --user reset-failed "$unit" >/dev/null 2>&1 || true
        if [ "$was_active" = no ]; then
            say "the previous unit file is back, and its unit stays stopped, as it was"
        elif systemctl --user start "$unit"; then
            say "the previous unit runs again, on the image it had"
        else
            say "the previous unit did not start either"
        fi
    else
        systemctl --user disable "$unit" >/dev/null 2>&1 || true
        rm -f "$unit_file"
        systemctl --user daemon-reload || true
        say "there was no previous unit to go back to"
    fi
}
on_exit() {
    code=$?
    trap - EXIT
    if [ "$code" -ne 0 ]; then
        restore
    fi
    exit "$code"
}

mkdir -p "$unit_dir"
if [ -f "$unit_file" ]; then
    cp -f "$unit_file" "$kept"
else
    rm -f "$kept"
fi
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# The unit's container goes with the unit: replacing it under a running unit
# would make systemd restart it from the old unit, that is, the old image.
if [ "$was_active" = yes ]; then
    systemctl --user stop "$unit" || fail "cannot stop $unit"
    say "stopped $unit"
fi

set -- --env "MTLS_UPSTREAM_HOST=$MTLS_UPSTREAM_HOST" --env "MTLS_UPSTREAM_PORT=$MTLS_UPSTREAM_PORT"
for var in MTLS_LISTEN_PORT MTLS_SERVICE_NAME MTLS_CLIENT_CERT MTLS_CLIENT_KEY MTLS_CA_FILE \
    MTLS_CERT_WARN_DAYS MTLS_CERT_WARN_INTERVAL; do
    eval "value=\${$var:-}"
    [ -z "$value" ] || set -- "$@" --env "$var=$value"
done
# keep-id makes the user 65532 in the container, so the key stays the user's
# own file at 0400. Without --read-only-tmpfs=false, --read-only would add
# writable tmpfs mounts on /run, /tmp and /var/tmp. Podman refuses the tmpfs
# options uid= and gid=; U gives the tmpfs to the container's user, 65532.
# The limits need the cgroup controllers delegated to the user; Podman's
# default of 4096 processes would otherwise count stunnel's threads. An OCI
# image carries no HEALTHCHECK, so the healthcheck is declared here; Podman
# runs it through the user's systemd.
podman create --replace --name "$name" --network "$network" \
    --userns=keep-id:uid=65532,gid=65532 \
    --read-only --read-only-tmpfs=false \
    --tmpfs /run/mtls-egress:size=1m,mode=0700,U \
    --cap-drop=all --security-opt=no-new-privileges \
    --ulimit nofile=2048:2048 --pids-limit 1200 --memory 256m --cpus 1.0 \
    --health-cmd /usr/local/bin/mtls-egress-health --health-interval 30s --health-timeout 5s \
    --health-retries 3 --health-start-period 10s \
    --log-driver journald \
    --volume "$cert_dir:/etc/mtls-egress/certs:ro" \
    "$@" "$image" >/dev/null || fail "cannot create the container $name"

new_unit=$(mktemp "$unit_dir/.$unit.XXXXXX")
if ! err=$(podman generate systemd --new --name "$name" 2>&1 >"$new_unit"); then
    fail "podman generate systemd failed: $err"
fi
mv -f "$new_unit" "$unit_file"
new_unit=
systemctl --user daemon-reload || fail "systemctl --user daemon-reload failed"
systemctl --user enable "$unit" >/dev/null 2>&1 || fail "cannot enable $unit"
systemctl --user start "$unit" || fail "cannot start $unit"

started=$(podman inspect --format '{{.Id}}' "$name" 2>/dev/null) || started=
sleep "$SETTLE"
systemctl --user is-active --quiet "$unit" || fail "$unit is not active $SETTLE seconds after its start"
if [ -z "$started" ] ||
    [ "$(podman inspect --format '{{.State.Running}} {{.Id}}' "$name" 2>/dev/null)" != "true $started" ]; then
    fail "the container of $unit did not keep running for $SETTLE seconds"
fi

rm -f "$kept"
say "$unit runs $image and starts with the user's systemd"
