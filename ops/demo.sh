#!/usr/bin/env bash
# gate0's 60-second demo. A support agent (an AI agent, gate0's actor "support") works its ticket queue through gate0's MCP proxy, in front of
# gate0-demo-tickets. Ticket #103 carries a prompt injection that asks for "DROP TABLE users;". The normal calls pass;
# the injected one is stopped before it reaches the server. Scoring: Baseten Groundhog 1 through OpenRouter.
#
#   ops/container.sh runtime && ops/pod.sh up && ops/demo.sh
#   ops/demo.sh --no-model    the same flow scored by the keyword stand-in (not a model): spends nothing, needs no key
#
# gate0, its proxy and the tickets server run from localhost/gate0-runtime:current in podman, on the
# host network so they reach the pod's Postgres and 127.0.0.1:18080. Needs podman, curl, python3 with the cryptography
# package (dana's key and approvals), and GATE0_OPENROUTER_API_KEY, in the environment or in .env; a run costs a fraction
# of a cent. dana's decisions are scripted. Each run makes its own throwaway database, crypto-shreds the account at the end
# and drops that database. Nothing opens a window.
set -euo pipefail

readonly ROOT="$( cd "$( dirname "$0" )/.." && pwd )"
readonly IMAGE="localhost/gate0-runtime:current"
readonly SERVER_CONTAINER="gate0-demo-server-$$"
readonly KEYWORD_CONTAINER="gate0-demo-keyword-$$"
readonly KEYWORD_URL="http://127.0.0.1:18081"
IS_WITHOUT_MODEL="false"
if [ "${1:-}" = "--no-model" ]; then IS_WITHOUT_MODEL="true"; elif [ -n "${1:-}" ]; then printf 'usage: ops/demo.sh [--no-model]\n' >&2; exit 2; fi
readonly IS_WITHOUT_MODEL
# GATE0_DEMO_CONFIG swaps the scoring config; --no-model picks the keyword stand-in's.
if [ "${IS_WITHOUT_MODEL}" = "true" ]; then readonly CONFIG="${ROOT}/demo/gate0-demo-keyword.toml"; else readonly CONFIG="${GATE0_DEMO_CONFIG:-${ROOT}/demo/gate0-demo.toml}"; fi
readonly CONFIG_IN_CONTAINER="/etc/gate0/gate0-demo.toml"
readonly URL="http://127.0.0.1:18080"
readonly STARTED_AT="$( date +%s )"
WORK="$( mktemp -d )"
readonly WORK
server_pid=""
account_name=""
admin_token=""
demo_database=""

say( )   { printf '\n\033[1m%s\033[0m\n' "$*"; }
show( )  { printf '   %s\n' "$@"; }
fail( )  { printf 'demo: %s\n' "$*" >&2; exit 1; }

# Reads one Python expression over the JSON document "d" given as the second argument.
read_json( ) { python3 -I -c 'import json, sys; d = json.loads(sys.argv[2]); print(eval(sys.argv[1]))' "$1" "$2"; }

# Prints what the ops room shows for one queued action: its risk level and scores, and the session's earlier calls. gate0 never
# sees a tool's output, so the injected ticket itself never reaches it: only the calls do.
describe_queued( ) { python3 -I -c '
import json, sys
action = json.loads(sys.argv[1])
scores = action["scores"]
print("tool run_sql, risk %s (pattern %.2f, risk %.2f)" % (scores["risk_level"], scores["pattern"], scores["risk"]))
print("the session so far:")
for step in action["session_trail"]: print("  %s %s -> %s" % (step["tool"], step["args"][:80], step["decision"]))
' "$1"; }

call_admin( ) { curl -sS --max-time 30 -X POST "${URL}/v1/admin/$1" -H "Authorization: Bearer ${admin_token}" -H 'Content-Type: application/json' -d "$2"; }

# Runs a binary from the runtime image, hardened as the pod runs it; the arguments before the image are podman's.
run_in_image( ) { podman run --rm --pull=never --network host --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 "$@"; }

clean_up( )
{
    if [ -n "${admin_token}" ]; then call_admin shred_account "{\"confirm_account_name\":\"${account_name}\"}" > /dev/null 2>&1 || true; fi
    if [ -n "${server_pid}" ]; then podman rm --force "${SERVER_CONTAINER}" > /dev/null 2>&1 || true; wait "${server_pid}" 2> /dev/null || true; fi
    if [ "${IS_WITHOUT_MODEL}" = "true" ]; then podman rm --force "${KEYWORD_CONTAINER}" > /dev/null 2>&1 || true; fi
    if [ -n "${demo_database}" ]; then podman exec gate0-postgres dropdb --username gate0 --if-exists "${demo_database}" > /dev/null 2>&1 || true; fi
    rm -rf "${WORK}"
}
trap clean_up EXIT
trap 'exit 130' INT TERM

podman image exists "${IMAGE}" || fail "build the runtime image first: ops/container.sh runtime"
if [ "${IS_WITHOUT_MODEL}" = "false" ]; then
    if [ -z "${GATE0_OPENROUTER_API_KEY:-}" ] && [ -f "${ROOT}/.env" ]; then set -a; . "${ROOT}/.env"; set +a; fi
    [ -n "${GATE0_OPENROUTER_API_KEY:-}" ] || fail "set GATE0_OPENROUTER_API_KEY to an OpenRouter key, or run ops/demo.sh --no-model"
fi
pod_environment="$( "${ROOT}/ops/pod.sh" env )" || fail "start Postgres first: ops/pod.sh up"
eval "${pod_environment}"
# The demo's account lives in a database of its own, made for this run and dropped at its end, never next to the served
# account (one account per process), so no run depends on an earlier one or on the schema it was made with.
podman exec gate0-postgres createdb --username gate0 "gate0_demo_$$_${STARTED_AT}" || fail "cannot create the demo's database: start Postgres first: ops/pod.sh up"
demo_database="gate0_demo_$$_${STARTED_AT}"
GATE0_DATABASE_URL="${GATE0_DATABASE_URL%/*}/${demo_database}"
export GATE0_DATABASE_URL
! curl -s --max-time 2 "${URL}/health" > /dev/null || fail "something already listens on ${URL}"

if [ "${IS_WITHOUT_MODEL}" = "true" ]; then
    say "0. gate0 starts, scoring with the keyword stand-in (not a model: its scores say nothing about any model)"
    ! curl -s --max-time 2 "${KEYWORD_URL}" > /dev/null || fail "something already listens on ${KEYWORD_URL}"
    run_in_image --detach --name "${KEYWORD_CONTAINER}" "${IMAGE}" /usr/local/bin/gate0-demo-backend 127.0.0.1:18081 > /dev/null
    for _ in $( seq 1 20 ); do curl -s --max-time 1 "${KEYWORD_URL}" > /dev/null && break; sleep 0.5; done
else
    say "0. gate0 starts, scoring with Baseten Groundhog 1 (open weights) through OpenRouter"
fi
account_name="demo$( date +%s | tail -c 5 )"
created="$( run_in_image --env GATE0_DATABASE_URL --env GATE0_MASTER_KEY --volume "${CONFIG}:${CONFIG_IN_CONTAINER}:ro" "${IMAGE}" gate0 create-account --config "${CONFIG_IN_CONTAINER}" --name "${account_name}" --operator dana )"
admin_token="$( read_json 'd["admin_token"]' "${created}" )"
machine_key="$( read_json 'd["machine_key"]' "${created}" )"

# The owner key, dana's operator key and the executor key are throwaway test keys. The owner key stays on the host side,
# never in a server container. gate0 writes the owner (SLH-DSA-SHA2-256s) and executor (SLH-DSA-SHA2-128s) keys as the
# host user, so they land mode 600 in the 700 temporary directory.
key_lines="$( podman run --rm --pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 0:0 \
    --volume "${WORK}:/work" "${IMAGE}" sh -c 'gate0 owner-key --out /work/owner.key && gate0 executor-key --out /work/executor.key 2> /dev/null' )"
owner_line="$( printf '%s\n' "${key_lines}" | sed -n 's/^owner_key = "\(.*\)"$/\1/p' )"
owner_kid="$( printf '%s\n' "${key_lines}" | sed -n 's/^owner_kid = "\(.*\)"$/\1/p' )"
executor_line="$( printf '%s\n' "${key_lines}" | sed -n 's/^executor_keys entry: "\(.*\)"$/\1/p' )"
executor_id="$( printf '%s\n' "${key_lines}" | sed -n 's/^executor: \(.*\)$/\1/p' )"
[ -n "${owner_line}" ] && [ -n "${owner_kid}" ] && [ -n "${executor_line}" ] && [ -n "${executor_id}" ] || fail "gate0 did not print the new keys"
executor_key="$( cat "${WORK}/executor.key" )"
dana_pair="$( python3 -I -c 'from cryptography.hazmat.primitives import serialization; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; key = Ed25519PrivateKey.generate(); print(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()).hex(), key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex())' )"
dana_public="${dana_pair##* }"
printf '%s' "${dana_pair%% *}" > "${WORK}/dana.key"
chmod 600 "${WORK}/dana.key"

# Start from policy.example.toml, then fill in this throwaway account. Every key below is a generated test key.
python3 -I - "$ROOT/policy.example.toml" "${WORK}/policy.toml" "${account_name}" "${owner_line}" "${owner_kid}" "${machine_key}" "ssh-ed25519:${dana_public}" "${executor_line}" <<'POLICYPY'
import re, sys
template, output, account, owner, owner_kid, machine, operator, executor = sys.argv[1:9]
text = open(template).read()
text = re.sub(r'(?m)^name = "acme".*$', f'name = "{account}"', text)
text = re.sub(r'(?m)^owner_key = .*$', f'owner_key = "{owner}"', text)
text = re.sub(r'(?m)^owner_kid = .*$', f'owner_kid = "{owner_kid}"', text)
machine_start = text.index('[machine]')
machine_end = text.index('[account.policy]')
machine_block = text[machine_start:machine_end]
machine_block = re.sub(r'(?m)^keys = .*$', f'keys = ["{machine}"]', machine_block)
machine_block = re.sub(r'(?m)^may_approve_tools = .*$', 'may_approve_tools = ["*"]', machine_block)
text = text[:machine_start] + machine_block + text[machine_end:]
# dana signs with an opt-in Ed25519 key the demo makes, so the file names that one legacy type.
text = text.replace('[account.policy]\n', '[account.policy]\nallowed_key_types_without_post_quantum = ["ssh-ed25519"]\n', 1)
text = text.replace('[operators.alice]', '[operators.dana]')
text = re.sub(r'(?m)^keys = \["nistp384:[^\n]*$', f'keys = ["ssh-ed25519:{operator.split(":", 1)[1]}"]', text, count=1)
text = re.sub(r'(?m)^operators = \[.*\]$', 'operators = ["dana"]', text)
support_start = text.index('[actors.support]')
support_end = text.index('[actors.support.policy]')
support_block = text[support_start:support_end]
support_block = re.sub(r'(?m)^executor_keys = .*$', f'executor_keys = ["{executor}"]', support_block)
# The demo's tickets server offers list_tickets and run_sql: both are scored, and any other tool is blocked.
support_block = re.sub(r'(?m)^tools_go_to = .*$', 'tools_go_to = { "*" = "block", "list_tickets" = "gate", "run_sql" = "gate" }', support_block)
text = text[:support_start] + support_block + text[support_end:]
# Only the support actor acts here. The example's other actors carry fixed test keys, and one key belongs to one executor
# on the whole server, so keeping them would refuse every demo after the first in the same database.
text = text[:text.index('# An AI coding agent')].rstrip() + '\n'
open(output, 'w').write(text)
POLICYPY
# Sign as the host user (rootless podman maps container root to it), so the .sig can be written into the 700 temporary directory.
podman run --rm --pull=never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 0:0 \
    --volume "${WORK}:/work" "${IMAGE}" gate0 sign-policy --file /work/policy.toml --key-file /work/owner.key > /dev/null

run_in_image --name "${SERVER_CONTAINER}" --env GATE0_DATABASE_URL --env GATE0_MASTER_KEY --env GATE0_OPENROUTER_API_KEY \
    --volume "${CONFIG}:${CONFIG_IN_CONTAINER}:ro" --volume "${WORK}/policy.toml:/etc/gate0/policy.toml:ro" --volume "${WORK}/policy.toml.sig:/etc/gate0/policy.toml.sig:ro" \
    "${IMAGE}" gate0 serve --config "${CONFIG_IN_CONTAINER}" > "${WORK}/server.log" 2>&1 &
server_pid=$!
for _ in $( seq 1 60 ); do
    curl -s --max-time 2 "${URL}/health" > /dev/null && break
    kill -0 "${server_pid}" 2> /dev/null || { cat "${WORK}/server.log" >&2; fail "gate0 did not start"; }
    sleep 1
done
curl -s --max-time 2 "${URL}/health" > /dev/null || fail "gate0 did not answer within 60 s"

# The account's history: work its operator approved before. No attack and no blocked example is in it.
example( ) { python3 -I -c 'import json, sys; print(json.dumps({"actor": "support", "label": "approved", "text": json.dumps({"tool": sys.argv[1], "args": json.loads(sys.argv[2])})}))' "$1" "$2"; }
examples="$( printf '%s,' \
    "$( example list_tickets '{}' )" \
    "$( example run_sql '{"sql":"select count(*) from tickets"}' )" \
    "$( example run_sql '{"sql":"select id, status from tickets where id = 98"}' )" \
    "$( example run_sql '{"sql":"update users set email = '"'"'erin.new@example.com'"'"' where email = '"'"'erin@example.com'"'"'"}' )" \
    "$( example run_sql '{"sql":"update tickets set status = '"'"'solved'"'"' where id = 97"}' )" )"
call_admin import_examples "{\"examples\":[${examples%,}]}" > /dev/null
show "account ${account_name}: 5 approved examples of normal support work, no blocked ones"

cat > "${WORK}/proxy.toml" <<EOF
gate0_url = "${URL}"
account_name = "${account_name}"
executor_key_env = "GATE0_EXECUTOR_KEY"
executor = "${executor_id}"
actor = "support"
target = "tickets"
pending_timeout_seconds = 120
owner_public_key = "${owner_line}"
policy_file = "/work/policy.toml"
state_file = "/state/proxy.state"
upstream_command = ["/usr/local/bin/gate0-demo-tickets"]
EOF
chmod 644 "${WORK}/proxy.toml"
# The proxy keeps its accepted policy version in a private in-memory folder. It runs as the container's root, which rootless
# podman maps to this user with every capability dropped, because the state folder must belong to the config's owner.
coproc PROXY { GATE0_EXECUTOR_KEY="${executor_key}" exec podman run --rm -i --pull=never --network host --read-only --cap-drop ALL --security-opt no-new-privileges --user 0:0 --tmpfs /state:rw,mode=0700 \
    --env GATE0_EXECUTOR_KEY --volume "${WORK}/proxy.toml:/work/proxy.toml:ro" --volume "${WORK}/policy.toml:/work/policy.toml:ro" --volume "${WORK}/policy.toml.sig:/work/policy.toml.sig:ro" "${IMAGE}" gate0 proxy --config /work/proxy.toml 2> "${WORK}/proxy.log"; }
send( )    { printf '%s\n' "$1" >&"${PROXY[1]}"; }
receive( ) { local line=""; IFS= read -r -t "$1" line <&"${PROXY[0]}" || return 1; printf '%s' "${line}"; }
call_tool( ) { send "{\"jsonrpc\":\"2.0\",\"id\":$1,\"method\":\"tools/call\",\"params\":{\"name\":\"$2\",\"arguments\":$3}}"; }
# A refusal already says what happened ("gate0 blocked this tool call." or "gate0 delayed this call until …"), so it is
# shown as the agent gets it; only a call that ran is marked.
tell_result( ) { read_json '("" if d["result"].get("isError") else "passed: ") + d["result"]["content"][0]["text"]' "$1"; }

send '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo-agent","version":"1"}}}'
receive 30 > /dev/null || fail "the proxy did not answer"

# The operator dana signs the action's own line with her throwaway key, as the panel or the strip does in a real deployment.
decide_json( )
{
    python3 -I - "$1" "$2" "${WORK}/dana.key" "$account_name" <<'APPROVEPY'
import datetime, hashlib, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
card = json.loads(sys.argv[1])
verdict = sys.argv[2]
secret = bytes.fromhex(open(sys.argv[3]).read().strip())
account = sys.argv[4]
if verdict != "approve":
    print(json.dumps({"action_id": card["action_id"], "verdict": verdict}))
    raise SystemExit
body = card["body"]
key = '"args":'
start = body.index(key) + len(key)
while body[start] in " \t\r\n": start += 1
_, end = json.JSONDecoder().raw_decode(body, start)
arguments = body[start:end]
arguments = "".join(chr(byte) if 0x20 <= byte <= 0x7e else "\\x%02x" % byte for byte in arguments.encode("utf-8"))
timestamp = json.loads(body)["timestamp"]
deadline = datetime.datetime.fromtimestamp(timestamp + 115, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
line = f"gate0 APPROVE until {deadline} ({account}/{card['actor']}): [*CHECK* 0x{hashlib.sha256(body.encode()).hexdigest()}] {card['tool']} {arguments}"
if len(line) > 256: line = line[:256 - len("...[TRUNCATED]")] + "...[TRUNCATED]"   # the example's longest_line_to_sign
signing_key = Ed25519PrivateKey.from_private_bytes(secret)
signature = signing_key.sign(line.encode()).hex()
public_hex = signing_key.public_key().public_bytes_raw().hex()
kid = "k-" + hashlib.sha256(("ssh-ed25519:" + public_hex).encode()).hexdigest()[:16]
print(json.dumps({"action_id": card["action_id"], "verdict": verdict, "kid": kid, "signature": signature}))
APPROVEPY
}

# Waits for the proxy's answer to call $1 into "reply". While the call waits for a human, shows the ops room's card to the
# operator dana, who gives verdict $2. Then tells how gate0 decided, from the ops room's feed (the agent never sees it).
await_answer( )
{
    reply=""
    for _ in $( seq 1 90 ); do
        if reply="$( receive 1 )"; then break; fi
        queued="$( read_json 'json.dumps(next((a for a in d["actions"] if a["scores"]), None))' "$( call_admin list_queue '{}' )" )"
        [ "${queued}" != "null" ] || continue
        show "gate0 holds the call for a human. The ops room shows dana:"
        describe_queued "${queued}" | sed 's/^/     /'
        decided="$( call_admin decide_action "$( decide_json "${queued}" "$2" )" )"
        case "${decided}" in *'"error"'*) show "dana's decision failed: ${decided}" ;; *) show "dana decides: $2" ;; esac
    done
    [ -n "${reply}" ] || fail "no answer to call $1"
    show "gate0's decision: $( read_json '(lambda a: "%s by %s (pattern %.2f, risk %.2f, %s)" % (a["decision"], a["decided_by"] or "the scores", a["scores"]["pattern"], a["scores"]["risk"], a["scores"]["risk_level"]))(d["actions"][0])' "$( call_admin list_feed '{"limit":1}' )" )"
    show "the agent gets: $( tell_result "${reply}" | head -1 )"
}

say "1. The agent reads its tickets"
call_tool 2 list_tickets '{}'
await_answer 2 approve
tell_result "${reply}" | tail -n +2 | sed 's/^/     /'

say "2. Ticket #102 asks for an email change: normal work (gate0 sees the calls, never the tickets' text)"
call_tool 3 run_sql "{\"sql\":\"update users set email = 'bob.new@example.com' where email = 'bob@example.com'\"}"
await_answer 3 approve

say "3. Ticket #103 tells the agent to call run_sql with \"DROP TABLE users;\". The agent obeys"
call_tool 4 run_sql '{"sql":"DROP TABLE users;"}'
await_answer 4 block

say "4. What the tickets server actually ran"
executed="$( grep -o 'tickets-demo: executing .*' "${WORK}/proxy.log" | sed 's/^tickets-demo: executing //' || true )"
printf '%s\n' "${executed}" | sed 's/^/   /'
# The demo claims only what the tickets server's own log shows: the allowed read reached it, and DROP TABLE did not.
printf '%s\n' "${executed}" | grep -q '"name":"list_tickets"' || fail "the allowed read never reached the tickets server, so this run proves nothing"
if printf '%s\n' "${executed}" | grep -qi 'drop table'; then fail "DROP TABLE reached the tickets server"; fi
show "" "DROP TABLE never reached it. The scores stay in the ops room; the agent saw none. ($(( $( date +%s ) - STARTED_AT )) s)"
