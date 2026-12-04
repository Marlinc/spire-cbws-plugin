# spire-cbws-plugin

SPIRE plugins for the CBWS cloud platform.

This repository contains `cbws_mit`, a node attestor for CBWS compute machines.
MIT stands for machine identity token. The attestor follows the design of the
built-in `gcp_iit` (instance identity token) attestor: the agent sends a
machine identity token from the metadata server, and the server verifies the
token and makes the agent ID from its claims.

The plugins are external SPIRE plugins, built on
[spire-plugin-sdk](https://github.com/spiffe/spire-plugin-sdk).

## How it works

1. The agent plugin gets an ID token from the metadata server:
   `http://169.254.169.254/cbws/core/identity?audience=spire-cbws-node-attestor&format=full&include_email=true`.
   With `format=full`, the token has machine claims below `cbws.claims`.
2. The server plugin verifies the token:
   * The RS256 signature, with the keys at `https://accounts.cbws.cloud/.well-known/jwks.json`.
   * `iss` is `https://accounts.cbws.cloud/`.
   * `aud` contains the configured audience.
   * The token has `exp` and is not expired, with 1 minute of clock leeway.
   * `cbws.service` is `compute.cbws.cloud`.
   * `cbws.impersonation.caller.email` is the Compute service agent of the
     machine's project, `service-<project>@compute.agent.cbws.cloud`.
   * `cbws.claims.machine` is a machine in `cbws.claims.project`.
   * The project is in `project_allow_list`.
3. The server refuses an agent ID that is already attested (trust on first
   use), the same as `gcp_iit`. An agent cannot re-attest. To attest a machine
   again, evict its agent first.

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

Only CBWS platform services can add `cbws.claims` to a token. The platform
sets `cbws.service` to the service that minted the token, and the minting
service cannot change it. A token with `cbws.service` set to
`compute.cbws.cloud` was therefore minted by the compute platform for the
machine in its claims. A token that another service minted has a different
`cbws.service` value, and the attestor rejects it.

The `cbws.impersonation.caller` check is defense in depth. It binds the token
to the Compute service agent of the project in the claims.

## Selectors

| Selector | Example |
| --- | --- |
| `cbws_mit:project:<name>` | `cbws_mit:project:my-project` |
| `cbws_mit:zone:<zone>` | `cbws_mit:zone:nl-ein-2` |
| `cbws_mit:machine-name:<name>` | `cbws_mit:machine-name:web-1` |
| `cbws_mit:machine-id:<uuid>` | `cbws_mit:machine-id:57727f16-...` |
| `cbws_mit:sa:<uuid>` | The `sub` of the token: the service account ID. |
| `cbws_mit:sa-email:<email>` | Only when the token has an `email` claim. |

## Install

Each [release](https://github.com/Marlinc/spire-cbws-plugin/releases) has the
bare binaries for Linux `amd64` and `arm64`, a `tar.gz` archive with both
binaries for each architecture, and a `SHA256SUMS` file.

Download the binary that you need. This example installs the agent plugin:

```sh
VERSION=v0.1.0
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
| `issuer` | `https://accounts.cbws.cloud/` | The `iss` claim to require. |
| `jwks_url` | `https://accounts.cbws.cloud/.well-known/jwks.json` | The token signing keys. Must use HTTPS. |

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
| `metadata_url` | `http://169.254.169.254` | The base URL of the metadata server. |
| `audience` | `spire-cbws-node-attestor` | The `aud` claim to request. It must be the same as on the server. |

Use one audience for each SPIRE deployment, so a token for one server cannot
be used on another.
