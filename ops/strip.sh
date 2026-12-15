#!/usr/bin/env bash
# The gate0 strip's toolchain lives in podman only; nothing is installed on the host.
#   ops/strip.sh image    build the toolchain image (Rust pinned by digest, WebKitGTK and GTK build packages, Xvfb)
#   ops/strip.sh build    build strip/target/release/gate0-strip in that image
#   ops/strip.sh run      run the strip from the image on this desktop, through X11 (XWayland on Wayland desktops),
#                         so it may place itself at the top center and stay on top; settings in ~/.config/gate0-strip;
#                         the desktop's fonts are read-only inside, and its light or dark setting is read at start
set -euo pipefail
readonly IMAGE="localhost/gate0-strip-build:1"
readonly CARGO_VOLUME="gate0-strip-cargo"
readonly BUILD_INPUTS=(Cargo.toml Cargo.lock core ee src tests demo llms.txt policy.example.toml strip)
cd "$( dirname "${BASH_SOURCE[0]}" )/.."

STAGING_DIRECTORY=""
cleanup_staging()
{
    if [[ -n "${STAGING_DIRECTORY}" ]]; then rm -rf "${STAGING_DIRECTORY}"; fi
}
trap cleanup_staging EXIT

build_image() { podman build --memory 6g -t "${IMAGE}" -f strip/Containerfile strip; }

build_strip()
{
    STAGING_DIRECTORY="$(mktemp -d -p /var/tmp)"
    # Only the tracked build inputs: the strip and the workspace whose core it uses. No key, secret or local config.
    git ls-files -z -- "${BUILD_INPUTS[@]}" \
        | tar --exclude='*.key' --exclude='.env*' --ignore-failed-read --null --files-from=- -cf - \
        | tar -C "${STAGING_DIRECTORY}" -xf -
    podman volume exists "${CARGO_VOLUME}" || podman volume create "${CARGO_VOLUME}" > /dev/null
    # --locked: the strip builds from its reviewed lock file, and a dependency change fails here instead of slipping in.
    podman run --rm --memory 6g --cpus 4 --cap-drop ALL --security-opt no-new-privileges -v "${STAGING_DIRECTORY}:/src" -v "${CARGO_VOLUME}:/usr/local/cargo/registry" -w /src/strip "${IMAGE}" cargo build --release --locked -j 4
    mkdir -p strip/target/release
    cp "${STAGING_DIRECTORY}/strip/target/release/gate0-strip" strip/target/release/.gate0-strip.new
    mv -f strip/target/release/.gate0-strip.new strip/target/release/gate0-strip
}

# The container cannot ask the desktop for its settings, so the light or dark preference is read here from the desktop
# portal (1 means dark) and handed over as GTK's dark variant, which WebKitGTK reports to the page as prefers-color-scheme.
# A change of the desktop's setting reaches the strip at its next start; the strip's own Light and Dark choices need none.
read_system_prefers_dark()
{
    [[ "$( timeout 3 busctl --user call org.freedesktop.portal.Desktop /org/freedesktop/portal/desktop org.freedesktop.portal.Settings ReadOne ss org.freedesktop.appearance color-scheme 2> /dev/null )" == "v u 1" ]]
}

run_strip()
{
    local config_directory="${HOME}/.config/gate0-strip"
    mkdir -p "${config_directory}" && chmod 700 "${config_directory}"
    local xauthority="${XAUTHORITY:-${HOME}/.Xauthority}"
    local theme_variables=()
    if read_system_prefers_dark; then theme_variables=(-e GTK_THEME=Adwaita:dark); fi
    podman run --rm --network host --memory 1g --cap-drop ALL --security-opt no-new-privileges \
        -v /tmp/.X11-unix:/tmp/.X11-unix:ro -v "${xauthority}:/tmp/xauthority:ro" -e XAUTHORITY=/tmp/xauthority -e "DISPLAY=${DISPLAY:-:0}" \
        -v "${PWD}/strip/target/release/gate0-strip:/usr/local/bin/gate0-strip:ro" -v "${config_directory}:/config" \
        -v /usr/share/fonts:/usr/share/fonts/host:ro "${theme_variables[@]}" \
        -e GATE0_STRIP_CONFIG_DIR=/config -e WEBKIT_DISABLE_COMPOSITING_MODE=1 -e LIBGL_ALWAYS_SOFTWARE=1 -e NO_AT_BRIDGE=1 \
        "${IMAGE}" gate0-strip
}

case "${1:-}" in
    image) build_image ;;
    build) build_strip ;;
    run) run_strip ;;
    *) sed -n '2,8p' "$0"; exit 1 ;;
esac
