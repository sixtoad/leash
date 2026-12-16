# The guest toolbox for --runtime apple: the host tools the native runtime
# calls (ip, iptables, sysctl, nsenter, unshare, mount), self-contained under
# /opt/leash so they run in any agent image whatever its distro or libc.
# Alpine binaries are relinked (patchelf) to a private musl loader and
# libraries in /opt/leash/lib. /opt/leash/etc/ca-certificates.crt is the CA
# bundle leashd's MITM proxy verifies upstream TLS with: slim agent images
# (e.g. node:22-slim) ship none.
FROM docker.io/library/alpine:3.22 AS build
RUN apk add --no-cache iproute2 iptables procps-ng util-linux-misc mount patchelf ca-certificates-bundle
RUN set -eux; \
    T=/opt/leash; mkdir -p $T/bin $T/libexec $T/lib/xtables $T/etc; \
    cp /etc/ssl/certs/ca-certificates.crt $T/etc/ca-certificates.crt; \
    loader=$(ls /lib/ld-musl-*.so.1); cp "$loader" $T/lib/; \
    bundle() { \
      dest=$1; src=$(readlink -f "$2"); cp "$src" "$dest"; \
      for lib in $(ldd "$src" 2>/dev/null | awk '/=>/ {print $3}'); do \
        [ -f "$T/lib/$(basename "$lib")" ] || cp -L "$lib" "$T/lib/"; \
      done; \
      patchelf --set-rpath $T/lib "$dest"; \
      case "$dest" in *.so) ;; *) patchelf --set-interpreter "$T/lib/$(basename "$loader")" "$dest" ;; esac; \
    }; \
    bundle $T/bin/ip "$(command -v ip)"; \
    bundle $T/bin/sysctl "$(command -v sysctl)"; \
    bundle $T/bin/nsenter "$(command -v nsenter)"; \
    bundle $T/bin/unshare "$(command -v unshare)"; \
    bundle $T/bin/mount "$(command -v mount)"; \
    bundle $T/libexec/xtables-nft-multi "$(command -v xtables-nft-multi)"; \
    for m in /usr/lib/xtables/*.so; do bundle "$T/lib/xtables/$(basename "$m")" "$m"; done; \
    for lib in $T/lib/*.so*; do \
      case "$lib" in */ld-musl-*) ;; *) patchelf --set-rpath $T/lib "$lib" ;; esac; \
    done; \
    printf '#!/bin/sh\nXTABLES_LIBDIR=/opt/leash/lib/xtables exec /opt/leash/libexec/xtables-nft-multi iptables "$@"\n' > $T/bin/iptables; \
    chmod 0755 $T/bin/iptables

# Self-test in a different distro: every tool must start with no Alpine around.
FROM docker.io/library/debian:trixie-slim
COPY --from=build /opt/leash /opt/leash
RUN set -eux; for t in ip sysctl nsenter unshare mount; do /opt/leash/bin/$t --version >/dev/null 2>&1 || /opt/leash/bin/$t -V; done; \
    /opt/leash/bin/iptables --version; grep -q 'BEGIN CERTIFICATE' /opt/leash/etc/ca-certificates.crt
