#!/usr/bin/env bash
# Build, test and lint gate0 inside podman, from a staged copy of the working tree.
#
#   ops/container.sh image    build the pinned Rust image with clippy and rustfmt (ops/build/Containerfile)
#   ops/container.sh build    build the binaries in that image and copy them to target/release/
#   ops/container.sh runtime  build the binaries in that image and put them in localhost/gate0-runtime:current, which
#                             ops/pod.sh and ops/demo.sh run; nothing is copied to the host (ops/runtime/Containerfile)
#   ops/container.sh package  put the binaries already in target/release/ (a host build) into the same runtime image
#   ops/container.sh test     run the whole suite in the test pod (ops/pod.sh test-up), against its own database
#   ops/container.sh clippy   check the formatting (cargo fmt --check), then run clippy for the core and with the
#                             Enterprise Edition
#   ops/container.sh fmt      format the Rust sources with cargo fmt, the strip's included, and write the changed files back
#
# The staging copies only the build inputs below, as git tracks them: a key, a secret or a local config, tracked or not,
# never enters a build.
# The image is pinned by digest and the cargo cache is per project (the volume gate0-cargo).
set -euo pipefail
readonly IMAGE="localhost/gate0-build:2"
readonly RUNTIME_IMAGE="localhost/gate0-runtime"
readonly RUNTIME_BINARIES=(gate0 gate0-hook gate0-demo-backend gate0-demo-tickets)
readonly CACHE_VOLUME="gate0-cargo"
# The workspace, the files it compiles in and the files the tests open: everything a build or a test run reads.
readonly BUILD_INPUTS=(Cargo.toml Cargo.lock core ee src tests demo llms.txt policy.example.toml)
# The strip is its own workspace; formatting reads only its manifest and sources.
readonly FORMAT_INPUTS=("${BUILD_INPUTS[@]}" strip/Cargo.toml strip/build.rs strip/src)
readonly TEST_POD_NAME="gate0-test"
readonly PROJECT_DIRECTORY="$( cd "$( dirname "${BASH_SOURCE[0]}" )/.." && pwd )"
cd "${PROJECT_DIRECTORY}"

STAGING_DIRECTORY=""
cleanup_staging()
{
    if [[ -n "${STAGING_DIRECTORY}" ]]; then rm -rf "${STAGING_DIRECTORY}"; fi
}
trap cleanup_staging EXIT

ensure_image()
{
    if ! podman image exists "${IMAGE}"; then podman build --memory 6g -t "${IMAGE}" -f ops/build/Containerfile ops/build; fi
}

# git lists the tracked files under the build inputs (or the paths given); a file deleted but not yet committed is
# skipped. *.key and .env* are excluded again, in case one was ever forced into git.
stage_tree()
{
    local inputs=("$@")
    if [[ ${#inputs[@]} -eq 0 ]]; then inputs=("${BUILD_INPUTS[@]}"); fi
    STAGING_DIRECTORY="$(mktemp -d -p /var/tmp)"
    git -C "${PROJECT_DIRECTORY}" ls-files -z -- "${inputs[@]}" \
        | tar -C "${PROJECT_DIRECTORY}" --exclude='*.key' --exclude='.env*' --ignore-failed-read --null --files-from=- -cf - \
        | tar -C "${STAGING_DIRECTORY}" -xf -
}

# A test run joins the test pod: it reaches the test Postgres and nothing of the served pod, and it holds only the test
# password and master key, passed through the environment so they never appear on a command line.
run_in_container()
{
    local network="$1"
    shift
    podman volume exists "${CACHE_VOLUME}" || podman volume create "${CACHE_VOLUME}" > /dev/null
    local network_flag=()
    local test_environment=()
    if [[ "${network}" == "test" ]]; then
        network_flag=(--pod "${TEST_POD_NAME}")
        test_environment=(-e GATE0_TEST_DATABASE_URL -e GATE0_TEST_MASTER_KEY)
        export GATE0_TEST_DATABASE_URL="postgres://gate0_test:$( cat "${PROJECT_DIRECTORY}/ops/secrets/test-postgres-password" )@127.0.0.1:5432/gate0_test"
        export GATE0_TEST_MASTER_KEY="$( cat "${PROJECT_DIRECTORY}/ops/secrets/test-master-key" )"
    fi
    podman run --rm "${network_flag[@]}" "${test_environment[@]}" \
        --cap-drop ALL --security-opt no-new-privileges \
        -v "${STAGING_DIRECTORY}:/src" -v "${CACHE_VOLUME}:/usr/local/cargo/registry" -w /src \
        "${IMAGE}" "$@"
}

publish_binary()
{
    local name="$1"
    cp "${STAGING_DIRECTORY}/target/release/${name}" "target/release/.${name}.new"
    mv -f "target/release/.${name}.new" "target/release/${name}"
}

build_binaries()
{
    ensure_image
    stage_tree
    run_in_container default cargo build --release --locked
    mkdir -p target/release
    publish_binary gate0
    publish_binary gate0-hook
    publish_binary gate0-demo-backend
    publish_binary gate0-demo-tickets
    echo "built in podman: target/release/gate0, gate0-hook and the two demos"
}

# The runtime image is tagged with the commit it was built from (plus "-dirty" for uncommitted changes) and as "current".
package_runtime_image()
{
    local binaries_directory="$1"
    local context
    context="$( mktemp -d -p /var/tmp )"
    for name in "${RUNTIME_BINARIES[@]}"; do cp "${binaries_directory}/${name}" "${context}/${name}"; done
    local label
    label="$( git -C "${PROJECT_DIRECTORY}" rev-parse --short HEAD )"
    if [[ -n "$( git -C "${PROJECT_DIRECTORY}" status --porcelain )" ]]; then label="${label}-dirty"; fi
    podman build --pull=never --memory 1g -t "${RUNTIME_IMAGE}:${label}" -t "${RUNTIME_IMAGE}:current" -f ops/runtime/Containerfile "${context}"
    rm -rf "${context}"
    echo "runtime image ${RUNTIME_IMAGE}:${label} (also :current), from the pinned Debian base"
}

# The podman path takes the binaries from the staging copy, never from target/, so no writable host file is ever run.
build_runtime_image()
{
    ensure_image
    stage_tree
    run_in_container default cargo build --release --locked
    package_runtime_image "${STAGING_DIRECTORY}/target/release"
}

run_tests()
{
    ensure_image
    "${PROJECT_DIRECTORY}/ops/pod.sh" test-up
    stage_tree
    run_in_container test cargo test --locked
    run_in_container test cargo test --locked --workspace --features ee
    echo "tests pass in podman, core and ee"
}

check_formatting()
{
    run_in_container default cargo fmt --all --check
    run_in_container default cargo fmt --manifest-path strip/Cargo.toml --check
}

# cargo fmt rewrites the staged copy; only the tracked Rust files it changed are copied back.
format_sources()
{
    ensure_image
    stage_tree "${FORMAT_INPUTS[@]}"
    run_in_container default cargo fmt --all
    run_in_container default cargo fmt --manifest-path strip/Cargo.toml
    local file
    local changed=0
    while IFS= read -r -d '' file; do
        if ! cmp -s "${STAGING_DIRECTORY}/${file}" "${file}"; then cp "${STAGING_DIRECTORY}/${file}" "${file}"; changed=$(( changed + 1 )); fi
    done < <( git -C "${PROJECT_DIRECTORY}" ls-files -z -- "${FORMAT_INPUTS[@]}" | grep -z '\.rs$' )
    echo "formatted in podman: ${changed} file(s) changed"
}

run_clippy()
{
    ensure_image
    stage_tree "${FORMAT_INPUTS[@]}"
    if ! run_in_container default cargo clippy --version > /dev/null 2>&1; then
        echo "cargo clippy is not in the pinned Rust image; rebuild the image with ops/container.sh image, whose Containerfile adds it" >&2
        return 1
    fi
    if ! check_formatting; then
        echo "the sources are not formatted as cargo fmt formats them; run ops/container.sh fmt" >&2
        return 1
    fi
    run_in_container default cargo clippy --all-targets --locked -- -D warnings
    run_in_container default cargo clippy --workspace --all-targets --features ee --locked -- -D warnings
    echo "the formatting is cargo fmt's, and clippy is clean in podman, both ways"
}

case "${1:-}" in
    image) podman build --memory 6g -t "${IMAGE}" -f ops/build/Containerfile ops/build ;;
    build) build_binaries ;;
    runtime) build_runtime_image ;;
    package) package_runtime_image "${PROJECT_DIRECTORY}/target/release" ;;
    test) run_tests ;;
    clippy) run_clippy ;;
    fmt) format_sources ;;
    *) sed -n '2,16p' "$0"; exit 1 ;;
esac
