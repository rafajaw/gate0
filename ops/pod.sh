#!/usr/bin/env bash
# gate0's podman pod: Postgres 18 and the gate0 server share one pod; only 127.0.0.1 ports are published. The test suite
# has its own pod and its own Postgres, with its own password and master key, and no way into the served database.
#
#   ops/pod.sh up       create the pod and start Postgres (data in the gate0-pgdata volume)
#   ops/pod.sh test-up  create the test pod and start its Postgres (gate0_test, in memory: wiped when it stops)
#   ops/pod.sh test-env print the test environment, for a host build's cargo test (127.0.0.1:55433)
#   ops/pod.sh test-down  stop and remove the test pod, and with it the test data
#   ops/pod.sh serve    start gate0 in the pod from localhost/gate0-runtime:current with gate0.local.toml
#   ops/pod.sh demo-backend  start the keyword demo backend (not a model) in the pod on 127.0.0.1:8081, from the same image
#   ops/pod.sh create-account <name> [operator]  create the account in the served database, from the same image
#   ops/pod.sh owner <folder> <command> [flags]  run a gate0 command (owner-key, executor-key, policy-to-sign, sign-policy)
#                       from the same image with only <folder> mounted, and no network: keys stay out of this repository;
#                       paths are relative to <folder>, which must exist and be private (chmod 700)
#   ops/pod.sh gate0 <command> [flags]  the same, in this directory, for commands that hold no secret (policy-to-sign, version)
#   ops/pod.sh env      print the served environment (the server and the demo database) for the host
#   ops/pod.sh status   show the pod's containers
#   ops/pod.sh down     stop and remove the pod (the data volume is kept)
set -euo pipefail

readonly POD_NAME="gate0"
readonly POSTGRES_IMAGE="docker.io/library/postgres:18@sha256:32f5fdbf4d27ebe0d4552313126a593400f40b21bff207e43617b2305838bce3"
# The binaries run from an image built in podman (ops/container.sh runtime), never from a writable host file.
readonly RUNTIME_IMAGE="localhost/gate0-runtime:current"
readonly HOST_GATE0_PORT="8080"
readonly HOST_POSTGRES_PORT="55432"
readonly TEST_POD_NAME="gate0-test"
readonly HOST_TEST_POSTGRES_PORT="55433"
readonly PROJECT_DIRECTORY="$( cd "$( dirname "${BASH_SOURCE[0]}" )/.." && pwd )"
readonly SECRETS_DIRECTORY="${PROJECT_DIRECTORY}/ops/secrets"

ensure_secrets()
{
    mkdir -p "${SECRETS_DIRECTORY}"
    chmod 700 "${SECRETS_DIRECTORY}"
    if [[ ! -s "${SECRETS_DIRECTORY}/postgres-password" ]]; then openssl rand -hex 24 > "${SECRETS_DIRECTORY}/postgres-password"; fi
    if [[ ! -s "${SECRETS_DIRECTORY}/master-key" ]]; then openssl rand -hex 32 > "${SECRETS_DIRECTORY}/master-key"; fi
    # The test suite's own secrets: a test run never holds the served database's password or master key.
    if [[ ! -s "${SECRETS_DIRECTORY}/test-postgres-password" ]]; then openssl rand -hex 24 > "${SECRETS_DIRECTORY}/test-postgres-password"; fi
    if [[ ! -s "${SECRETS_DIRECTORY}/test-master-key" ]]; then openssl rand -hex 32 > "${SECRETS_DIRECTORY}/test-master-key"; fi
    chmod 600 "${SECRETS_DIRECTORY}"/*
}

read_postgres_password() { cat "${SECRETS_DIRECTORY}/postgres-password"; }

# gate0 is the served account's database (one account per process). ops/demo.sh makes a throwaway database of its own for
# each run, so the demo's account never lands next to the served one. The suite's gate0_test lives in the test pod.

start_pod()
{
    ensure_secrets
    if ! podman pod exists "${POD_NAME}"; then
        podman pod create --name "${POD_NAME}" --publish "127.0.0.1:${HOST_GATE0_PORT}:8080" --publish "127.0.0.1:${HOST_POSTGRES_PORT}:5432"
    fi
    if ! podman container exists gate0-postgres; then
        podman run --detach --pod "${POD_NAME}" --name gate0-postgres \
            --memory 1g --security-opt no-new-privileges \
            --env POSTGRES_USER=gate0 --env POSTGRES_DB=gate0 --env POSTGRES_PASSWORD_FILE=/run/secrets/postgres-password \
            --volume "${SECRETS_DIRECTORY}/postgres-password:/run/secrets/postgres-password:ro" \
            --volume gate0-pgdata:/var/lib/postgresql \
            "${POSTGRES_IMAGE}"
    else
        podman start gate0-postgres
    fi
    for _ in $( seq 1 60 ); do
        if podman exec gate0-postgres pg_isready --username gate0 --dbname gate0 --host 127.0.0.1 > /dev/null 2>&1; then
            echo "postgres is ready on 127.0.0.1:${HOST_POSTGRES_PORT} (database gate0)"
            return 0
        fi
        sleep 1
    done
    echo "postgres did not become ready; see: podman logs gate0-postgres" >&2
    return 1
}

# The test database runs in memory in its own pod: a test run joins that pod, so it reaches this Postgres and nothing of
# the served pod, and it logs in with the test password only.
start_test_pod()
{
    ensure_secrets
    if ! podman pod exists "${TEST_POD_NAME}"; then
        podman pod create --name "${TEST_POD_NAME}" --publish "127.0.0.1:${HOST_TEST_POSTGRES_PORT}:5432" > /dev/null
    fi
    if ! podman container exists gate0-test-postgres; then
        podman run --detach --pod "${TEST_POD_NAME}" --name gate0-test-postgres \
            --memory 1g --security-opt no-new-privileges \
            --env POSTGRES_USER=gate0_test --env POSTGRES_DB=gate0_test --env POSTGRES_PASSWORD_FILE=/run/secrets/postgres-password \
            --volume "${SECRETS_DIRECTORY}/test-postgres-password:/run/secrets/postgres-password:ro" \
            --tmpfs /var/lib/postgresql:rw,size=512m \
            "${POSTGRES_IMAGE}" > /dev/null
    else
        podman start gate0-test-postgres > /dev/null
    fi
    for _ in $( seq 1 60 ); do
        if podman exec gate0-test-postgres pg_isready --username gate0_test --dbname gate0_test --host 127.0.0.1 > /dev/null 2>&1; then
            echo "the test postgres is ready in pod ${TEST_POD_NAME} (database gate0_test, in memory)"
            return 0
        fi
        sleep 1
    done
    echo "the test postgres did not become ready; see: podman logs gate0-test-postgres" >&2
    return 1
}

require_runtime_image()
{
    if ! podman image exists "${RUNTIME_IMAGE}"; then echo "build the runtime image first: ops/container.sh runtime (it builds in podman)" >&2; return 1; fi
}

start_server()
{
    local config_file="${PROJECT_DIRECTORY}/gate0.local.toml"
    if [[ ! -f "${config_file}" ]]; then echo "create ${config_file} from gate0.example.toml (listen = \"0.0.0.0:8080\") first" >&2; return 1; fi
    require_runtime_image
    podman rm --force gate0-server > /dev/null 2>&1 || true
    # The owner-signed policy.local.toml (git-ignored) is the account's only source of truth. Both files are required.
    if [[ ! -f "${PROJECT_DIRECTORY}/policy.local.toml" ]] || [[ ! -f "${PROJECT_DIRECTORY}/policy.local.toml.sig" ]]; then
        echo "sign the policy file in the owner's private folder (ops/pod.sh owner <folder> sign-policy --file policy.toml --key-file owner.key), then copy policy.toml and policy.toml.sig here as policy.local.toml and policy.local.toml.sig" >&2
        return 1
    fi
    # The server runs as nobody: the signed pair holds no secret, and must be readable by others (install -m 644).
    for policy_part in policy.local.toml policy.local.toml.sig; do
        if [[ $(( 8#$( stat -c '%a' "${PROJECT_DIRECTORY}/${policy_part}" ) & 4 )) -eq 0 ]]; then echo "${policy_part} is not readable by the server, which runs as nobody: chmod 644 ${policy_part} (it holds no secret)" >&2; return 1; fi
    done
    local policy_mounts=(--volume "${PROJECT_DIRECTORY}/policy.local.toml:/etc/gate0/policy.toml:ro" --volume "${PROJECT_DIRECTORY}/policy.local.toml.sig:/etc/gate0/policy.toml.sig:ro")
    podman run --detach --pull=never --pod "${POD_NAME}" --name gate0-server \
        --memory 512m --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 \
        --env "GATE0_DATABASE_URL=postgres://gate0:$( read_postgres_password )@127.0.0.1:5432/gate0" \
        --env "GATE0_MASTER_KEY=$( cat "${SECRETS_DIRECTORY}/master-key" )" \
        --env-file <( env | grep -E '^GATE0_[A-Z_]*API_KEY=' || true ) \
        $( [[ -f "${PROJECT_DIRECTORY}/.env" ]] && printf -- '--env-file %s' "${PROJECT_DIRECTORY}/.env" ) \
        --volume "${config_file}:/etc/gate0/gate0.toml:ro" "${policy_mounts[@]}" \
        "${RUNTIME_IMAGE}" /usr/local/bin/gate0 serve --config /etc/gate0/gate0.toml
    echo "gate0 is starting on http://127.0.0.1:${HOST_GATE0_PORT} (podman logs -f gate0-server)"
}

create_account()
{
    local name="${1:-}"
    local operator="${2:-owner}"
    local config_file="${PROJECT_DIRECTORY}/gate0.local.toml"
    if [[ -z "${name}" ]]; then echo "usage: ops/pod.sh create-account <name> [operator]" >&2; return 2; fi
    if [[ ! -f "${config_file}" ]]; then echo "create ${config_file} from gate0.example.toml first" >&2; return 1; fi
    require_runtime_image
    podman run --rm --pull=never --pod "${POD_NAME}" \
        --memory 512m --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 \
        --env "GATE0_DATABASE_URL=postgres://gate0:$( read_postgres_password )@127.0.0.1:5432/gate0" \
        --env "GATE0_MASTER_KEY=$( cat "${SECRETS_DIRECTORY}/master-key" )" \
        --volume "${config_file}:/etc/gate0/gate0.toml:ro" \
        "${RUNTIME_IMAGE}" /usr/local/bin/gate0 create-account --config /etc/gate0/gate0.toml --name "${name}" --operator "${operator}"
}

# Rootless podman maps the container's root to this user, and with every capability dropped it reads and writes only what
# this user may; the project directory is the only mount and there is no network.
run_gate0_command()
{
    run_gate0_in_folder "${PROJECT_DIRECTORY}" "$@"
}

# The owner key and the executor keys are made and used in a private folder outside the repository: only that folder is
# mounted, so no key file ever lands in the tree an agent or a build can read.
run_gate0_in_folder()
{
    local folder="$1"
    shift
    require_runtime_image
    if [[ ! -d "${folder}" ]]; then echo "${folder} does not exist: create it first (mkdir -m 700 ${folder})" >&2; return 1; fi
    if [[ "$( stat -c '%a' "${folder}" )" != "700" ]] && [[ "${folder}" != "${PROJECT_DIRECTORY}" ]]; then echo "${folder} must be private: chmod 700 ${folder}" >&2; return 1; fi
    podman run --rm --pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 0:0 \
        --volume "$( cd "${folder}" && pwd ):/work" --workdir /work "${RUNTIME_IMAGE}" /usr/local/bin/gate0 "$@"
}

start_demo_backend()
{
    require_runtime_image
    podman rm --force gate0-demo-backend > /dev/null 2>&1 || true
    podman run --detach --pull=never --pod "${POD_NAME}" --name gate0-demo-backend \
        --memory 128m --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 \
        "${RUNTIME_IMAGE}" /usr/local/bin/gate0-demo-backend 127.0.0.1:8081
    echo "demo backend (keyword heuristics, not a model) at http://127.0.0.1:8081/v1 inside the pod"
}

print_environment()
{
    ensure_secrets
    echo "export GATE0_DATABASE_URL='postgres://gate0:$( read_postgres_password )@127.0.0.1:${HOST_POSTGRES_PORT}/gate0'"
    echo "export GATE0_MASTER_KEY='$( cat "${SECRETS_DIRECTORY}/master-key" )'"
}

print_test_environment()
{
    ensure_secrets
    echo "export GATE0_TEST_DATABASE_URL='postgres://gate0_test:$( cat "${SECRETS_DIRECTORY}/test-postgres-password" )@127.0.0.1:${HOST_TEST_POSTGRES_PORT}/gate0_test'"
    echo "export GATE0_TEST_MASTER_KEY='$( cat "${SECRETS_DIRECTORY}/test-master-key" )'"
}

case "${1:-}" in
    up) start_pod ;;
    test-up) start_test_pod ;;
    test-env) print_test_environment ;;
    test-down) podman pod rm --force "${TEST_POD_NAME}" ;;
    serve) start_server ;;
    demo-backend) start_demo_backend ;;
    create-account) shift; create_account "$@" ;;
    gate0) shift; run_gate0_command "$@" ;;
    owner) shift; [[ $# -ge 2 ]] || { echo "usage: ops/pod.sh owner <private folder> <gate0 command> [flags]" >&2; exit 2; }; run_gate0_in_folder "$@" ;;
    env) print_environment ;;
    status) podman pod ps --filter "name=${POD_NAME}"; podman ps --all --pod --filter "pod=${POD_NAME}" ;;
    down) podman pod rm --force "${POD_NAME}" ;;
    *) sed -n '2,16p' "$0"; exit 2 ;;
esac
