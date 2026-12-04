// Package common holds the types and rules that the agent and server plugins
// of the cbws_iit node attestor share.
package common

import (
	"bytes"
	"fmt"
	"strings"
	"text/template"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	// PluginName is the name of the node attestor in SPIRE configuration.
	PluginName = "cbws_iit"

	// DefaultAudience is the aud claim the agent requests and the server
	// expects. Both sides must agree on it.
	DefaultAudience = "spire-cbws-node-attestor"

	// DefaultIssuer is the issuer of CBWS ID tokens.
	DefaultIssuer = "https://accounts.cbws.cloud/"

	// ComputeService is the value of cbws.service in a token that the compute
	// platform issued for a machine through the metadata server.
	ComputeService = "compute.cbws.cloud"

	// computeAgentDomain is the domain of the per-project Compute service
	// agent that requests ID tokens on behalf of machines.
	computeAgentDomain = "compute.agent.cbws.cloud"

	// DefaultAgentPathTemplate builds the agent ID path below /spire/agent.
	// The machine ID, not the name, keeps the ID unique when a machine is
	// deleted and recreated with the same name.
	DefaultAgentPathTemplate = "/{{ .PluginName }}/{{ .ProjectName }}/{{ .MachineID }}"
)

// IdentityToken is the claims set of an ID token from the CBWS metadata server,
// requested with format=full.
type IdentityToken struct {
	jwt.Claims

	AuthorizedParty string `json:"azp"`
	Email           string `json:"email"`
	CBWS            CBWS   `json:"cbws"`
}

// CBWS is the platform-specific part of the token.
type CBWS struct {
	Service       string        `json:"service"`
	Claims        MachineClaims `json:"claims"`
	Impersonation Impersonation `json:"impersonation"`
}

// MachineClaims identify the machine that requested the token.
type MachineClaims struct {
	CreateTime string `json:"create_time"`
	Machine    string `json:"machine"`
	MachineID  string `json:"machine_id"`
	Project    string `json:"project"`
	Zone       string `json:"zone"`
}

// Impersonation records the principal that minted the token for the service
// account.
type Impersonation struct {
	Caller Principal `json:"caller"`
}

// Principal is a CBWS principal.
type Principal struct {
	Email string `json:"email"`
	ID    string `json:"id"`
}

// ProjectName returns the short project name, such as "marlinc-test" for
// "projects/marlinc-test".
func (m MachineClaims) ProjectName() string {
	return strings.TrimPrefix(m.Project, "projects/")
}

// MachineName returns the short machine name, such as "web-1" for
// "projects/p/machines/web-1".
func (m MachineClaims) MachineName() string {
	return strings.TrimPrefix(m.Machine, m.Project+"/machines/")
}

// ValidateMachineClaims checks that the token was minted by the compute
// platform for a machine, and that its machine claims are consistent. The
// signature, issuer, audience and lifetime are checked separately.
//
// The service check is what makes the machine claims trustworthy: the platform
// sets cbws.service to the minting service, and only platform services can add
// cbws claims, so no other principal can produce a compute token. The caller
// check binds the token to the project's Compute service agent as defense in
// depth.
func (t IdentityToken) ValidateMachineClaims() error {
	c := t.CBWS.Claims

	if t.CBWS.Service != ComputeService {
		return fmt.Errorf("token service is %q, want %q", t.CBWS.Service, ComputeService)
	}
	if !strings.HasPrefix(c.Project, "projects/") || c.ProjectName() == "" || strings.Contains(c.ProjectName(), "/") {
		return fmt.Errorf("token project %q is not a project resource name", c.Project)
	}
	if !strings.HasPrefix(c.Machine, c.Project+"/machines/") || c.MachineName() == "" || strings.Contains(c.MachineName(), "/") {
		return fmt.Errorf("token machine %q is not a machine in project %q", c.Machine, c.Project)
	}
	if c.MachineID == "" {
		return fmt.Errorf("token has no machine_id claim")
	}
	if c.Zone == "" {
		return fmt.Errorf("token has no zone claim")
	}

	wantCaller := ComputeServiceAgent(c.ProjectName())
	if t.CBWS.Impersonation.Caller.Email != wantCaller {
		return fmt.Errorf("token was minted by %q, want the Compute service agent %q", t.CBWS.Impersonation.Caller.Email, wantCaller)
	}
	return nil
}

// ComputeServiceAgent returns the email of the Compute service agent of a
// project.
func ComputeServiceAgent(project string) string {
	return "service-" + project + "@" + computeAgentDomain
}

// AgentPathTemplate renders the path of an agent ID from a token.
type AgentPathTemplate struct {
	tmpl *template.Template
}

// ParseAgentPathTemplate parses a text/template for the agent ID path.
func ParseAgentPathTemplate(text string) (*AgentPathTemplate, error) {
	tmpl, err := template.New("agent-path").Option("missingkey=error").Parse(text)
	if err != nil {
		return nil, err
	}
	return &AgentPathTemplate{tmpl: tmpl}, nil
}

type agentPathData struct {
	PluginName     string
	ProjectName    string
	MachineName    string
	MachineID      string
	Zone           string
	ServiceAccount string
}

// MakeAgentID builds the agent SPIFFE ID for a validated token. The path is
// always below /spire/agent, as SPIRE requires for agent IDs.
func MakeAgentID(td spiffeid.TrustDomain, tmpl *AgentPathTemplate, token IdentityToken) (spiffeid.ID, error) {
	var buf bytes.Buffer
	err := tmpl.tmpl.Execute(&buf, agentPathData{
		PluginName:     PluginName,
		ProjectName:    token.CBWS.Claims.ProjectName(),
		MachineName:    token.CBWS.Claims.MachineName(),
		MachineID:      token.CBWS.Claims.MachineID,
		Zone:           token.CBWS.Claims.Zone,
		ServiceAccount: token.Subject,
	})
	if err != nil {
		return spiffeid.ID{}, fmt.Errorf("render agent path template: %w", err)
	}

	path := buf.String()
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return spiffeid.FromPath(td, "/spire/agent"+path)
}
