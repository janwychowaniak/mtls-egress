# docker-compose 1.x for T18, from the Ubuntu release that packages exactly the
# version under test: 20.04 carries 1.25.0 and 22.04 carries 1.29.2. It talks to
# the host's daemon through the mounted socket, so nothing is installed on the
# host. The build stops when the package carries another version.
ARG BASE
FROM ${BASE}
ARG VERSION
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends docker-compose \
    && rm -rf /var/lib/apt/lists/* \
    && test "$(docker-compose version --short)" = "$VERSION"
