# The fake upstream of the tests, on the image's own pinned base: stunnel in
# server mode (the TLS server that requires a client certificate), python3 for
# the CONNECT proxy, the target and the clients, openssl for direct probes.
ARG BASE=docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
FROM ${BASE}
RUN apk add --no-cache stunnel python3 openssl
COPY fakeup.py upstream.sh /app/
