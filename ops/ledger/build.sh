#!/usr/bin/env bash
# The Ledger signer, built entirely in podman from the vendored npm tarballs in vendor/.
#
#   ops/ledger/build.sh vendor   fetch every tarball the lock names, keep it only if it matches the lock's SHA-512 and the
#                                registry's integrity, print each publisher and repository, then check the registry's
#                                signatures and the provenance attestations with npm audit signatures (needs the network)
#   ops/ledger/build.sh build    install from vendor/ alone and bundle, with no network: dist/ledger-sign.html, the
#                                one-page signer, and core/src/ledger-signer.js, the module the panel loads on demand
#
# Nothing is installed on the host, and no package runs an install script.
set -euo pipefail

readonly NODE_IMAGE="docker.io/library/node@sha256:e0e989b967dacc279681ed81774b2ce9eeebbb0efb8e0c427573235bebf1eda1"
readonly DIRECTORY="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
readonly PANEL_MODULE="${DIRECTORY}/../../core/src/ledger-signer.js"

readonly CONTAINER_OPTIONS=( --rm --pull=never --cap-drop ALL --security-opt no-new-privileges --user 0:0 )

# Installs the locked tree from vendor/ into a throwaway copy inside the container: npm's cache is filled from the
# tarballs, and `npm ci --offline` refuses anything the cache does not hold.
readonly INSTALL_FROM_VENDOR='mkdir -p /tmp/w && cp -r /work/package.json /work/package-lock.json /work/build.mjs /work/page.html /work/src /tmp/w/ && cd /tmp/w && for tarball in /work/vendor/*.tgz; do npm cache add "${tarball}" > /dev/null; done && npm ci --offline --ignore-scripts --no-audit --no-fund'

case "${1:-build}" in
    vendor)
        podman run "${CONTAINER_OPTIONS[@]}" --volume "${DIRECTORY}:/work" --workdir /work "${NODE_IMAGE}" node vendor.mjs
        podman run "${CONTAINER_OPTIONS[@]}" --volume "${DIRECTORY}:/work:ro" "${NODE_IMAGE}" bash -c "${INSTALL_FROM_VENDOR} && npm audit signatures"
        ;;
    build)
        mkdir -p "${DIRECTORY}/dist"
        podman run "${CONTAINER_OPTIONS[@]}" --network none --volume "${DIRECTORY}:/work:ro" --volume "${DIRECTORY}/dist:/out" "${NODE_IMAGE}" bash -c "${INSTALL_FROM_VENDOR} && node build.mjs /out"
        cp "${DIRECTORY}/dist/ledger-signer.js" "${PANEL_MODULE}"
        echo "core/src/ledger-signer.js: $( wc -c < "${PANEL_MODULE}" ) bytes"
        ;;
    *) sed -n '2,10p' "$0"; exit 2 ;;
esac
