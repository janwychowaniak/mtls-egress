#!/bin/sh
# The fake egress proxy: stunnel in server mode requires a client certificate
# issued by the client CA and terminates TLS; behind it, fakeup.py is the
# CONNECT proxy. Files come from /pki. The environment chooses the case:
#   FAKE_SERVER_CERT, FAKE_SERVER_KEY  the certificate the proxy presents
#   FAKE_TLS_MAX                       e.g. TLSv1.1: offer only TLS below 1.2
#   FAKE_IDENT                         the proxy's name in its log lines
#   FAKE_DENY                          a host the proxy refuses with 403
#   FAKE_HANGUP                        a host for which the proxy closes without a word
set -eu
conf=/tmp/stunnel-server.conf
{
    echo "foreground = yes"
    echo "pid ="
    echo "debug = 7"
    echo "[upstream]"
    echo "accept = 0.0.0.0:8443"
    echo "connect = 127.0.0.1:3128"
    echo "cert = /pki/${FAKE_SERVER_CERT:-server.crt}"
    echo "key = /pki/${FAKE_SERVER_KEY:-server.key}"
    echo "CAfile = /pki/client-ca.crt"
    echo "verifyChain = yes"
    if [ -n "${FAKE_TLS_MAX:-}" ]; then
        echo "sslVersionMin = TLSv1"
        echo "sslVersionMax = $FAKE_TLS_MAX"
        echo "ciphers = DEFAULT:@SECLEVEL=0"
    fi
} >"$conf"
set -- --ident "${FAKE_IDENT:-proxy}"
if [ -n "${FAKE_DENY:-}" ]; then
    set -- "$@" --deny "$FAKE_DENY"
fi
if [ -n "${FAKE_HANGUP:-}" ]; then
    set -- "$@" --hangup "$FAKE_HANGUP"
fi
python3 /app/fakeup.py proxy --listen 127.0.0.1:3128 "$@" &
exec stunnel "$conf"
