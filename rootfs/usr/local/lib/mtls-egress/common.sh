# shellcheck shell=sh
# Shared by mtls-egress-entrypoint, mtls-egress-health and mtls-egress-reload:
# the parameters with their defaults, the checks with their codes (README:
# "Health, and a start that fails"), the certificate details, and the image's
# own log lines.

CERT_DIR=/etc/mtls-egress/certs
RUN_DIR=/run/mtls-egress
# shellcheck disable=SC2034 # used by the scripts that source this file
CONF=$RUN_DIR/stunnel.conf
# shellcheck disable=SC2034
VERSION_FILE=/usr/local/share/mtls-egress/VERSION
BEGIN_CERT='-----BEGIN CERTIFICATE-----'

uid=$(id -u)
gid=$(id -g)

# stunnel's timestamp format, in UTC: the image carries no time zone data.
ts() { date -u '+%Y.%m.%d %H:%M:%S'; }

# say WORDS: one line of the image's own on standard output.
say() { printf '%s mtls-egress %s\n' "$(ts)" "$*"; }

# die CODE MESSAGE: one line on standard error, then exit with the check's code.
die() {
    code=$1
    shift
    printf '%s mtls-egress error: %s\n' "$(ts)" "$*" >&2
    exit "$code"
}

# esc TEXT: escape '"' and '\' for a quoted field.
esc() { printf '%s' "$1" | sed 's/[\\"]/\\&/g'; }

load_params() {
    MTLS_UPSTREAM_HOST=${MTLS_UPSTREAM_HOST:-}
    MTLS_UPSTREAM_PORT=${MTLS_UPSTREAM_PORT:-}
    MTLS_LISTEN_PORT=${MTLS_LISTEN_PORT:-8443}
    MTLS_SERVICE_NAME=${MTLS_SERVICE_NAME:-egress}
    MTLS_CLIENT_CERT=${MTLS_CLIENT_CERT:-client.crt}
    MTLS_CLIENT_KEY=${MTLS_CLIENT_KEY:-client.key}
    MTLS_CA_FILE=${MTLS_CA_FILE:-ca.crt}
    MTLS_CERT_WARN_DAYS=${MTLS_CERT_WARN_DAYS:-30}
    MTLS_CERT_WARN_INTERVAL=${MTLS_CERT_WARN_INTERVAL:-86400}
    CERT=$CERT_DIR/$MTLS_CLIENT_CERT
    KEY=$CERT_DIR/$MTLS_CLIENT_KEY
    CA=$CERT_DIR/$MTLS_CA_FILE
}

is_uint() {
    case $1 in '' | *[!0-9]*) return 1 ;; esac
    return 0
}

check_port() { # NAME VALUE
    case $2 in
        0* | *[!0-9]* | '') die 11 "$1 is not a port number (1-65535): $2" ;;
    esac
    if [ "${#2}" -gt 5 ] || [ "$2" -gt 65535 ]; then
        die 11 "$1 is not a port number (1-65535): $2"
    fi
}

# is_dns_name NAME: labels of letters, digits and '-', 1-63 long, not starting
# or ending with '-', at most 253 in all, and a last label that is not all
# digits, which rules out IPv4 literals. IPv6 literals fail on ':'.
is_dns_name() {
    [ "${#1}" -le 253 ] || return 1
    case $1 in '' | .* | *. | *..*) return 1 ;; esac
    rest=$1
    while :; do
        label=${rest%%.*}
        case $label in '' | -* | *- | *[!A-Za-z0-9-]*) return 1 ;; esac
        [ "${#label}" -le 63 ] || return 1
        [ "$label" = "$rest" ] && break
        rest=${rest#*.}
    done
    case $label in *[!0-9]*) return 0 ;; esac
    return 1
}

# Codes 10-12: the parameters, in this order.
check_params() {
    [ -n "$MTLS_UPSTREAM_HOST" ] || die 10 "MTLS_UPSTREAM_HOST is not set"
    [ -n "$MTLS_UPSTREAM_PORT" ] || die 10 "MTLS_UPSTREAM_PORT is not set"
    check_port MTLS_UPSTREAM_PORT "$MTLS_UPSTREAM_PORT"
    check_port MTLS_LISTEN_PORT "$MTLS_LISTEN_PORT"
    case $MTLS_SERVICE_NAME in
        *[!A-Za-z0-9._-]*)
            die 11 "MTLS_SERVICE_NAME may hold only letters, digits, \".\", \"_\" and \"-\", at most 32: $MTLS_SERVICE_NAME" ;;
    esac
    [ "${#MTLS_SERVICE_NAME}" -le 32 ] ||
        die 11 "MTLS_SERVICE_NAME may hold only letters, digits, \".\", \"_\" and \"-\", at most 32: $MTLS_SERVICE_NAME"
    for name in MTLS_CLIENT_CERT MTLS_CLIENT_KEY MTLS_CA_FILE; do
        eval "value=\$$name"
        # shellcheck disable=SC2154 # set by the eval above
        case $value in
            */* | . | ..) die 11 "$name must be a plain file name: $value" ;;
        esac
    done
    is_uint "$MTLS_CERT_WARN_DAYS" ||
        die 11 "MTLS_CERT_WARN_DAYS is not a whole number of days: $MTLS_CERT_WARN_DAYS"
    if ! is_uint "$MTLS_CERT_WARN_INTERVAL" || [ "$MTLS_CERT_WARN_INTERVAL" -eq 0 ]; then
        die 11 "MTLS_CERT_WARN_INTERVAL is not a whole number of seconds above 0: $MTLS_CERT_WARN_INTERVAL"
    fi
    is_dns_name "$MTLS_UPSTREAM_HOST" ||
        die 12 "MTLS_UPSTREAM_HOST is not a DNS name: $MTLS_UPSTREAM_HOST"
}

# why_unreadable FILE: what stands in the way, for a message.
why_unreadable() {
    if [ ! -x "$CERT_DIR" ]; then
        printf '(directory %s cannot be searched)' "$CERT_DIR"
    elif [ -e "$1" ]; then
        printf '(owner %s, mode %04d)' "$(stat -L -c '%u:%g' "$1")" "$(stat -L -c '%a' "$1")"
    else
        printf '(no such file)'
    fi
}

# all_certs FILE: every certificate of FILE as OpenSSL reads it, one
# normalised PEM block each. It is the reading stunnel uses for its CA file,
# with CRLF line endings, text around the blocks and TRUSTED CERTIFICATE blocks
# accepted, so the checks follow it rather than a parser of their own. It
# prints nothing when OpenSSL cannot read the file or one of its certificates.
all_certs() {
    openssl crl2pkcs7 -nocrl -certfile "$1" 2>/dev/null | openssl pkcs7 -print_certs 2>/dev/null
}

# nth_cert FILE N: the Nth certificate of FILE, as all_certs reads it.
nth_cert() {
    all_certs "$1" | awk -v n="$2" -v begin="$BEGIN_CERT" '
        $0 == begin { i++ }
        i == n { print }
        i == n && $0 == "-----END CERTIFICATE-----" { exit }'
}

# cert_count FILE: how many certificates all_certs reads in FILE.
cert_count() { all_certs "$1" | grep -cx -- "$BEGIN_CERT" || true; }

# plain_blocks FILE: how many blocks of FILE begin with a plain CERTIFICATE line,
# CRLF tolerated. stunnel also reads its CA file as the list of CA names, which
# takes only such blocks: a TRUSTED CERTIFICATE alone leaves it with "No trusted
# certificates found", although OpenSSL reads the block.
plain_blocks() { awk -v begin="$BEGIN_CERT" '{ sub(/\r$/, "") } $0 == begin { n++ } END { print n + 0 }' "$1"; }

# The details of one certificate, read from standard input.
subject_of() { openssl x509 -noout -subject -nameopt RFC2253 2>/dev/null | sed 's/^subject=//'; }
# 2027-03-01T12:00:00Z
not_after_of() { openssl x509 -noout -enddate -dateopt iso_8601 2>/dev/null | sed 's/^notAfter=//; s/ /T/'; }
not_before_of() { openssl x509 -noout -startdate -dateopt iso_8601 2>/dev/null | sed 's/^notBefore=//; s/ /T/'; }
sha256_of() { openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*Fingerprint=//'; }

# epoch_of 2027-03-01T12:00:00Z
epoch_of() { date -u -D '%Y-%m-%dT%H:%M:%SZ' -d "$1" +%s; }

# days_left EPOCH: whole days from now, rounded down, negative once past.
days_left() {
    d=$(($1 - $(date -u +%s)))
    if [ "$d" -ge 0 ]; then
        echo $((d / 86400))
    else
        echo $((-((-d + 86399) / 86400)))
    fi
}

# Codes 13-19: the files, in this order.
check_files() {
    [ -r "$CA" ] || die 13 "CA file $CA cannot be read by uid $uid gid $gid $(why_unreadable "$CA")"
    ca_count=$(cert_count "$CA")
    [ "${ca_count:-0}" -gt 0 ] || die 14 "CA file $CA does not parse as a PEM certificate"
    [ "$(plain_blocks "$CA")" -gt 0 ] ||
        die 14 "CA file $CA holds no plain CERTIFICATE block (stunnel does not load a TRUSTED CERTIFICATE alone)"

    [ -r "$CERT" ] ||
        die 15 "client certificate $CERT cannot be read by uid $uid gid $gid $(why_unreadable "$CERT")"
    openssl x509 -in "$CERT" -noout 2>/dev/null ||
        die 15 "client certificate $CERT does not parse as a PEM certificate"
    cert_subject=$(subject_of <"$CERT")
    cert_not_after=$(not_after_of <"$CERT")
    cert_not_before=$(not_before_of <"$CERT")
    now=$(date -u +%s)
    [ "$now" -lt "$(epoch_of "$cert_not_after")" ] ||
        die 16 "client certificate \"$(esc "$cert_subject")\" expired on $cert_not_after"
    [ "$now" -ge "$(epoch_of "$cert_not_before")" ] ||
        die 16 "client certificate \"$(esc "$cert_subject")\" is not valid before $cert_not_before"

    [ -r "$KEY" ] || die 17 "client key $KEY cannot be read by uid $uid gid $gid $(why_unreadable "$KEY")"
    openssl pkey -in "$KEY" -passin pass: -noout 2>/dev/null ||
        die 18 "client key $KEY does not parse as an unencrypted private key"
    key_pub=$(openssl pkey -in "$KEY" -passin pass: -pubout -outform DER 2>/dev/null | sha256sum)
    cert_pub=$(openssl x509 -in "$CERT" -noout -pubkey 2>/dev/null |
        openssl pkey -pubin -outform DER 2>/dev/null | sha256sum)
    [ "$key_pub" = "$cert_pub" ] ||
        die 19 "client key $KEY does not match the client certificate \"$(esc "$cert_subject")\""
}

# warn_if_close KIND: one warning line when the certificate on standard input
# expires within the window; silent when it does not parse.
warn_if_close() {
    pem=$(cat)
    na=$(printf '%s\n' "$pem" | not_after_of)
    [ -n "$na" ] || return 0
    left=$(days_left "$(epoch_of "$na")")
    if [ "$left" -lt "$MTLS_CERT_WARN_DAYS" ]; then
        subject=$(printf '%s\n' "$pem" | subject_of)
        say "warning certificate=$1 subject=\"$(esc "$subject")\" not_after=$na days_left=$left window_days=$MTLS_CERT_WARN_DAYS"
    fi
}

# The client certificate and every certificate of the CA file, from disk.
expiry_warnings() {
    openssl x509 -in "$CERT" 2>/dev/null | warn_if_close client
    n=$(cert_count "$CA")
    i=1
    while [ "$i" -le "${n:-0}" ]; do
        nth_cert "$CA" "$i" | warn_if_close ca
        i=$((i + 1))
    done
}
