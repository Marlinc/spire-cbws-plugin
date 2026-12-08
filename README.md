# spire-cbws-plugin

SPIRE plugins for the CBWS cloud platform.

This repository contains `cbws_mit`, a node attestor for CBWS compute machines.
MIT stands for machine identity token. The attestor follows the design of the
built-in `gcp_iit` (instance identity token) attestor: the agent sends a
machine identity token from the metadata server, and the server verifies the
token and makes the agent ID from its claims.

The plugins are external SPIRE plugins, built on
[spire-plugin-sdk](https://github.com/spiffe/spire-plugin-sdk). They get and
validate tokens with the [CBWS SDK for Go](https://github.com/cbws/go-sdk).

## How it works

1. The agent plugin gets a full ID token from the metadata server, with the
   SDK's `metadata.IDTokenSource`. The request is
   `http://169.254.169.254/cbws/core/identity?audience=spire-cbws-node-attestor&format=full&include_email=true`.
   With `format=full`, the token has machine claims below `cbws.claims`.
2. The server plugin validates the token with the SDK's `idtoken.Validator`:
   * The RS256 signature, with the issuer's keys from its OIDC discovery
     document. The keys must be on the issuer's origin.
   * `iss` is `https://accounts.cbws.cloud/`.
   * `aud` contains the configured audience.
   * The token has `exp` and is not expired, with 30 seconds of clock leeway.
   * `cbws.service` is `compute.cbws.cloud`.
   * `cbws.claims.machine` is a machine in `cbws.claims.project`.
   * The project is in `project_allow_list`.
3. By default, the server refuses an agent ID that is already attested (trust
   on first use), the same as `gcp_iit`. An agent cannot re-attest. To attest a
   machine again, evict its agent first. With `can_reattest = true`, the server
   skips this check and the agent re-attests with a new token in place of
   renewing its SVID. See [Re-attestation](#re-attestation).

The default agent ID is
`spiffe://<trust-domain>/spire/agent/cbws_mit/<project>/<machine-id>`. It uses the
machine ID, so a machine that is deleted and created again with the same name
gets a new ID.

## Requirements

* The machine has a service account. Without one, the metadata server returns
  `404`.
* The machine type supports `/cbws/core/identity`. At the time of writing, only
  the `s2` types do.

## Security assumption

The plain ID token identifies the service account, not the machine. Every
principal that can act as the service account can get one. This attestor
trusts the machine claims only because of the `cbws.service` check.

Only CBWS platform services can add `cbws.claims` to a token. IAM sets
`cbws.service` from the identity of the service that minted the token, and the
minting service cannot change it. A token with `cbws.service` set to
`compute.cbws.cloud` was therefore minted by the compute platform for the
machine in its claims. A token that another service minted has a different
`cbws.service` value, and the attestor rejects it.

## Selectors

| Selector | Example |
| --- | --- |
| `cbws_mit:project:<name>` | `cbws_mit:project:my-project` |
| `cbws_mit:zone:<zone>` | `cbws_mit:zone:nl-ein-2`. Only when compute knows the zone. |
| `cbws_mit:machine-name:<name>` | `cbws_mit:machine-name:web-1` |
| `cbws_mit:machine-id:<uuid>` | `cbws_mit:machine-id:57727f16-...` |
| `cbws_mit:sa:<uuid>` | The `sub` of the token: the service account ID. |
| `cbws_mit:sa-email:<email>` | Only when the token has an `email` claim. |

## Install

Each [release](https://github.com/Marlinc/spire-cbws-plugin/releases) has the
bare binaries for Linux `amd64` and `arm64`, a `tar.gz` archive with both
binaries for each architecture, and a `SHA256SUMS` file.

Download the binary that you need. This example installs the agent plugin of
the latest release. To install a specific release, set `VERSION` to its tag,
such as `v0.2.0`.

```sh
VERSION=$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
  https://github.com/Marlinc/spire-cbws-plugin/releases/latest)
VERSION=${VERSION##*/}
ARCH=amd64
BASE=https://github.com/Marlinc/spire-cbws-plugin/releases/download/$VERSION
FILE=spire-cbws-plugin-agent_${VERSION}_linux_$ARCH

curl -fsSLO "$BASE/$FILE"
curl -fsSLO "$BASE/spire-cbws-plugin_${VERSION}_SHA256SUMS"
sha256sum --check --ignore-missing "spire-cbws-plugin_${VERSION}_SHA256SUMS"
install -m 0755 "$FILE" /opt/spire/plugins/spire-cbws-plugin-agent
```

The hash of the binary in `SHA256SUMS` is the value for `plugin_checksum` in
the SPIRE configuration:

```sh
grep " $FILE\$" "spire-cbws-plugin_${VERSION}_SHA256SUMS" | cut -d' ' -f1
```

For the server plugin, use `spire-cbws-plugin-server` in place of
`spire-cbws-plugin-agent`.

## Build

```sh
go build -o spire-cbws-plugin-agent ./cmd/agent
go build -o spire-cbws-plugin-server ./cmd/server
go test ./...
```

## Configuration

### Server

```hcl
NodeAttestor "cbws_mit" {
  plugin_cmd      = "/opt/spire/plugins/spire-cbws-plugin-server"
  plugin_checksum = "<sha256 of the binary>"
  plugin_data {
    project_allow_list = ["my-project"]
  }
}
```

| Key | Default | Description |
| --- | --- | --- |
| `project_allow_list` | Required | The projects whose machines can attest, as `my-project` or `projects/my-project`. |
| `agent_path_template` | `/{{ .PluginName }}/{{ .ProjectName }}/{{ .MachineID }}` | A Go text/template for the agent ID path below `/spire/agent`. Fields: `PluginName`, `ProjectName`, `MachineName`, `MachineID`, `Zone`, `ServiceAccount`. |
| `audience` | `spire-cbws-node-attestor` | The `aud` claim to require. It must be the same as on the agent. |
| `issuer` | `https://accounts.cbws.cloud/` | The `iss` claim to require. The signing keys come from its OIDC discovery document. Must use HTTPS. |
| `can_reattest` | `false` | Let agents re-attest with a new token, and turn off the trust on first use check. See [Re-attestation](#re-attestation). |

### Agent

```hcl
NodeAttestor "cbws_mit" {
  plugin_cmd      = "/opt/spire/plugins/spire-cbws-plugin-agent"
  plugin_checksum = "<sha256 of the binary>"
  plugin_data {}
}
```

| Key | Default | Description |
| --- | --- | --- |
| `audience` | `spire-cbws-node-attestor` | The `aud` claim to request. It must be the same as on the server. |

The agent always uses the metadata server at `169.254.169.254`.

Use one audience for each SPIRE deployment, so a token for one server cannot
be used on another.

## Re-attestation

With `can_reattest = true`, the server marks each agent as able to re-attest.
The agent then gets a new token from the metadata server and attests again
when its SVID is near expiry, in place of renewing it. An agent that is
evicted, or that loses its data directory, also attests again without manual
action. The agent configuration does not change.

The option has an effect only at attestation. An agent that attested before
you enabled it stays not re-attestable: it renews its SVID and does not attest
again, also after a restart. To change such an agent, make it attest again.
For example, stop the agent, remove its data directory and start it again.

With this option, the last path segment of each agent ID must be the machine
ID, so `agent_path_template` must end with `{{ .MachineID }}`. Without the
trust on first use check, a shared agent ID lets one machine attest as
another. The server refuses a template that does not end with the machine ID,
and refuses each attestation whose agent ID does not end with it.

The server then does not check if the agent ID is already attested. Every
attestation must still pass all the token checks above.

Re-attestation removes the protection of trust on first use. Any process that
gets a valid token for the machine can attest as that machine. On a machine
where an unprivileged process can connect to the metadata server, that process
can get the agent identity of the machine. It then gets every workload
identity that the registration entries give to that agent.

The agent identity alone gives nothing. The risk is in the registration
entries. Before you enable the option, make sure that only root can connect to
the metadata server on every machine that has registration entries. Include
these machines:

* Machines that are the parent of an entry, through their agent ID.
* Machines that match a node alias that is the parent of an entry. A node
  alias with a selector such as `cbws_mit:project:<name>` matches every
  machine in that project, so the guard is then necessary on all of them.

A machine in `project_allow_list` without the guard and without registration
entries gets only its own agent identity.

Use a short `agent_ttl` on the server with this option, so that the agent
attests again often and a deleted or changed machine loses its identity soon.
