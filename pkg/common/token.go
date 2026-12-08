// Package common holds the names and rules that the agent and server plugins
// of the cbws_mit node attestor share.
package common

import (
	"bytes"
	"fmt"
	"strings"
	"text/template"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"go.cbws.cloud/sdk/idtoken"
)

const (
	// PluginName is the name of the node attestor in SPIRE configuration.
	PluginName = "cbws_mit"

	// DefaultAudience is the aud claim the agent requests and the server
	// expects. Both sides must agree on it.
	DefaultAudience = "spire-cbws-node-attestor"

	// DefaultAgentPathTemplate builds the agent ID path below /spire/agent.
	// The machine ID, not the name, keeps the ID unique when a machine is
	// deleted and recreated with the same name.
	DefaultAgentPathTemplate = "/{{ .PluginName }}/{{ .ProjectName }}/{{ .MachineID }}"
)

// Machine is what the server knows about an attesting machine, from a
// validated machine identity token.
type Machine struct {
	ProjectName string
	MachineName string
	MachineID   string
	// Zone is empty when compute does not know it.
	Zone string
	// ServiceAccount is the sub claim: the ID of the machine's service account.
	ServiceAccount string
	// ServiceAccountEmail is empty when the token has no email claim.
	ServiceAccountEmail string
}

// NewMachine builds a Machine from the attested claims of a validated token,
// and checks that the claims name a machine in its project.
func NewMachine(claims *idtoken.MachineClaims, subject, email string) (Machine, error) {
	project, ok := strings.CutPrefix(claims.Project, "projects/")
	if !ok || project == "" || strings.Contains(project, "/") {
		return Machine{}, fmt.Errorf("token project %q is not a project resource name", claims.Project)
	}

	name, ok := strings.CutPrefix(claims.Machine, claims.Project+"/machines/")
	if !ok || name == "" || strings.Contains(name, "/") {
		return Machine{}, fmt.Errorf("token machine %q is not a machine in project %q", claims.Machine, claims.Project)
	}

	if claims.MachineID == "" {
		return Machine{}, fmt.Errorf("token has no machine ID")
	}

	if subject == "" {
		return Machine{}, fmt.Errorf("token has no sub claim")
	}

	return Machine{
		ProjectName:         project,
		MachineName:         name,
		MachineID:           claims.MachineID,
		Zone:                claims.Zone,
		ServiceAccount:      subject,
		ServiceAccountEmail: email,
	}, nil
}

// AgentPathTemplate renders the path of an agent ID for a machine.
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

// MakeAgentID builds the agent SPIFFE ID for a machine. The path is always
// below /spire/agent, as SPIRE requires for agent IDs.
func MakeAgentID(td spiffeid.TrustDomain, tmpl *AgentPathTemplate, m Machine) (spiffeid.ID, error) {
	var buf bytes.Buffer
	err := tmpl.tmpl.Execute(&buf, agentPathData{
		PluginName:     PluginName,
		ProjectName:    m.ProjectName,
		MachineName:    m.MachineName,
		MachineID:      m.MachineID,
		Zone:           m.Zone,
		ServiceAccount: m.ServiceAccount,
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
