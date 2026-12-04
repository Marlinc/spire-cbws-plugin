#!/usr/bin/env bash
# End-to-end test of cbws_mit on a CBWS machine.
#
# Run it as root on an s2 machine that has a service account, with the plugin
# binaries in the same directory:
#
#   ./run.sh
#
# It starts a SPIRE server and agent on 127.0.0.1, attests the agent with
# cbws_mit, and then checks that a second attestation of the same machine is
# refused. Everything it creates is under a temporary directory that is
# removed on exit.
set -euo pipefail

SPIRE_VERSION=1.16.0
SPIRE_SHA256=7bcf5e167151a1fc58293768462b44e155ba8784214582aefa6adf18c633d1d5
TRUST_DOMAIN=example.org
MD=http://169.254.169.254

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
pids=()
cleanup() {
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

for bin in spire-cbws-plugin-agent spire-cbws-plugin-server; do
	[[ -x "$here/$bin" ]] || fail "$here/$bin is missing or not executable"
done

project=$(curl -sf "$MD/cbws/core/project-name") || fail "cannot read project name from the metadata server"
[[ -n "$project" ]] || fail "metadata server returned an empty project name"
echo "Project: $project"

echo "== Token claims (format=full, include_email=true)"
token=$(curl -sf "$MD/cbws/core/identity?audience=spire-cbws-node-attestor&format=full&include_email=true") ||
	fail "metadata server refused the ID token request"
payload=$(cut -d. -f2 <<<"$token" | tr '_-' '/+')
while (( ${#payload} % 4 )); do payload+="="; done
base64 -d <<<"$payload" | jq . || fail "cannot decode the token payload"

echo "== Download SPIRE $SPIRE_VERSION"
cd "$work"
curl -sSLf -o spire.tgz "https://github.com/spiffe/spire/releases/download/v$SPIRE_VERSION/spire-$SPIRE_VERSION-linux-amd64-musl.tar.gz"
echo "$SPIRE_SHA256  spire.tgz" | sha256sum -c --quiet || fail "SPIRE tarball checksum mismatch"
tar xzf spire.tgz
bin="$work/spire-$SPIRE_VERSION/bin"

server_sum=$(sha256sum "$here/spire-cbws-plugin-server" | cut -d' ' -f1)
agent_sum=$(sha256sum "$here/spire-cbws-plugin-agent" | cut -d' ' -f1)

cat >server.conf <<EOF
server {
    bind_address = "127.0.0.1"
    bind_port = "8081"
    socket_path = "$work/server.sock"
    trust_domain = "$TRUST_DOMAIN"
    data_dir = "$work/server"
    log_level = "DEBUG"
}
plugins {
    DataStore "sql" {
        plugin_data {
            database_type = "sqlite3"
            connection_string = "$work/server/datastore.sqlite3"
        }
    }
    KeyManager "memory" {
        plugin_data {}
    }
    NodeAttestor "cbws_mit" {
        plugin_cmd = "$here/spire-cbws-plugin-server"
        plugin_checksum = "$server_sum"
        plugin_data {
            project_allow_list = ["$project"]
        }
    }
}
EOF

write_agent_conf() {
	cat >"$1" <<EOF
agent {
    data_dir = "$2"
    socket_path = "$2/agent.sock"
    log_level = "DEBUG"
    trust_domain = "$TRUST_DOMAIN"
    server_address = "127.0.0.1"
    server_port = 8081
    insecure_bootstrap = true
}
plugins {
    KeyManager "memory" {
        plugin_data {}
    }
    NodeAttestor "cbws_mit" {
        plugin_cmd = "$here/spire-cbws-plugin-agent"
        plugin_checksum = "$agent_sum"
        plugin_data {}
    }
    WorkloadAttestor "unix" {
        plugin_data {}
    }
}
EOF
}

wait_healthy() { # <command...>
	for _ in $(seq 60); do
		if "$@" >/dev/null 2>&1; then return 0; fi
		sleep 1
	done
	return 1
}

echo "== Start server"
mkdir -p server
"$bin/spire-server" run -config server.conf >server.log 2>&1 &
pids+=($!)
wait_healthy "$bin/spire-server" healthcheck -socketPath "$work/server.sock" ||
	{ tail -40 server.log; fail "server did not become healthy"; }
pass "server is healthy"

echo "== First attestation"
mkdir -p agent1
write_agent_conf agent1.conf "$work/agent1"
"$bin/spire-agent" run -config agent1.conf >agent1.log 2>&1 &
pids+=($!)
wait_healthy "$bin/spire-agent" healthcheck -socketPath "$work/agent1/agent.sock" ||
	{ tail -40 agent1.log; tail -40 server.log; fail "agent did not attest"; }
pass "agent attested"

"$bin/spire-server" agent list -socketPath "$work/server.sock" | tee agents.txt
agent_id=$(grep -o "spiffe://$TRUST_DOMAIN/spire/agent/cbws_mit/$project/[^ ]*" agents.txt | head -1)
[[ -n "$agent_id" ]] || fail "agent list has no cbws_mit agent ID for project $project"
"$bin/spire-server" agent show -socketPath "$work/server.sock" -spiffeID "$agent_id" | tee agent.txt
for sel in project zone machine-name machine-id sa sa-email; do
	grep -q "cbws_mit:$sel:" agent.txt || fail "agent has no $sel selector"
done
pass "agent ID and selectors are present"

echo "== Second attestation of the same machine"
mkdir -p agent2
write_agent_conf agent2.conf "$work/agent2"
set +e
timeout 30 "$bin/spire-agent" run -config agent2.conf >agent2.log 2>&1
rc=$?
set -e
if grep -q "attestation data has already been used" agent2.log server.log; then
	pass "second attestation refused (agent exit code $rc)"
else
	tail -40 agent2.log
	fail "second attestation was not refused with the expected error (agent exit code $rc)"
fi

echo "ALL PASSED"
