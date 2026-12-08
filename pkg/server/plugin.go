// Package server implements the server side of the cbws_mit node attestor. It
// validates a machine identity token from the CBWS metadata server with the
// CBWS SDK, and derives the agent ID and selectors from its machine claims.
package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/hcl"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	agentstorev1 "github.com/spiffe/spire-plugin-sdk/proto/spire/hostservice/server/agentstore/v1"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"go.cbws.cloud/sdk/idtoken"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/marlinc/spire-cbws-plugin/pkg/common"
)

// computeService is the only service trusted to attest machine claims. It is
// named here rather than taken from the SDK's default list, so the set of
// trusted attesters changes only with this plugin.
const computeService = "compute.cbws.cloud"

var (
	_ pluginsdk.NeedsLogger       = (*Plugin)(nil)
	_ pluginsdk.NeedsHostServices = (*Plugin)(nil)
)

// Config is the HCL configuration of the server plugin.
type Config struct {
	// ProjectAllowList names the projects whose machines may attest, as
	// "my-project" or "projects/my-project". Required.
	ProjectAllowList []string `hcl:"project_allow_list"`
	// AgentPathTemplate is a text/template for the agent ID path below
	// /spire/agent.
	AgentPathTemplate string `hcl:"agent_path_template"`
	// Audience is the aud claim to require. It must match the agent.
	Audience string `hcl:"audience"`
	// Issuer is the iss claim to require. Its signing keys are found through
	// its OIDC discovery document.
	Issuer string `hcl:"issuer"`
	// CanReattest lets an attested agent attest again with a new token, in
	// place of renewing its SVID, and turns off the trust on first use check.
	// Any process that can get a token from the metadata server can then
	// attest as the machine and get the identities that registration entries
	// give to it. Every machine with registration entries must therefore
	// limit the metadata server to privileged processes.
	CanReattest bool `hcl:"can_reattest"`

	trustDomain spiffeid.TrustDomain
	projects    []string
	pathTmpl    *common.AgentPathTemplate
	validator   *idtoken.Validator
}

// Plugin is the server node attestor.
type Plugin struct {
	nodeattestorv1.UnimplementedNodeAttestorServer
	configv1.UnimplementedConfigServer

	mtx    sync.RWMutex
	config *Config
	logger hclog.Logger
	store  agentstorev1.AgentStoreServiceClient

	httpClient *http.Client
}

// New returns an unconfigured server plugin.
func New() *Plugin {
	return &Plugin{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		logger:     hclog.NewNullLogger(),
	}
}

// SetLogger implements pluginsdk.NeedsLogger.
func (p *Plugin) SetLogger(logger hclog.Logger) {
	p.logger = logger
}

// BrokerHostServices implements pluginsdk.NeedsHostServices. The AgentStore
// host service is required to refuse a second attestation of the same agent
// ID when can_reattest is off.
func (p *Plugin) BrokerHostServices(broker pluginsdk.ServiceBroker) error {
	if !broker.BrokerClient(&p.store) {
		return status.Error(codes.Internal, "required AgentStore host service not available")
	}
	return nil
}

// Attest validates the token in the attestation payload and returns the agent
// ID and selectors.
func (p *Plugin) Attest(stream nodeattestorv1.NodeAttestor_AttestServer) error {
	config, err := p.getConfig()
	if err != nil {
		return err
	}

	req, err := stream.Recv()
	if err != nil {
		return err
	}
	payload := req.GetPayload()
	if len(payload) == 0 {
		return status.Error(codes.InvalidArgument, "missing attestation payload")
	}

	machine, err := p.validate(stream.Context(), config, string(payload))
	if err != nil {
		return err
	}

	if !slices.Contains(config.projects, machine.ProjectName) {
		return status.Errorf(codes.PermissionDenied, "identity token project %q is not in the allow list", machine.ProjectName)
	}

	id, err := common.MakeAgentID(config.trustDomain, config.pathTmpl, machine)
	if err != nil {
		return status.Errorf(codes.Internal, "failed to create agent ID: %v", err)
	}

	if config.CanReattest {
		if err := checkMachineAgentID(id, machine.MachineID); err != nil {
			p.logger.Error("Agent ID does not end with the machine ID", "spiffe_id", id.String(), "machine_id", machine.MachineID)
			return status.Errorf(codes.Internal, "agent ID cannot be used with can_reattest: %v", err)
		}
	} else {
		if err := p.assessTOFU(stream.Context(), id.String()); err != nil {
			return err
		}
	}

	return stream.Send(&nodeattestorv1.AttestResponse{
		Response: &nodeattestorv1.AttestResponse_AgentAttributes{
			AgentAttributes: &nodeattestorv1.AgentAttributes{
				SpiffeId:       id.String(),
				SelectorValues: selectorValues(machine),
				CanReattest:    config.CanReattest,
			},
		},
	})
}

// validate checks the signature, issuer, audience and lifetime of the token,
// and that a trusted compute service attested its machine claims. The platform
// sets the attesting service from the identity of the service that minted the
// token, so no other principal can produce a token that compute attested.
func (p *Plugin) validate(ctx context.Context, config *Config, raw string) (common.Machine, error) {
	payload, err := config.validator.Validate(ctx, raw, config.Audience)
	if err != nil {
		return common.Machine{}, status.Errorf(codes.PermissionDenied, "invalid identity token: %v", err)
	}

	claims, err := payload.Machine(computeService)
	if err != nil {
		return common.Machine{}, status.Errorf(codes.PermissionDenied, "identity token is not a machine identity token: %v", err)
	}

	email, _ := payload.Claims["email"].(string)
	machine, err := common.NewMachine(claims, payload.Subject, email)
	if err != nil {
		return common.Machine{}, status.Errorf(codes.PermissionDenied, "identity token is not a machine identity token: %v", err)
	}
	return machine, nil
}

func (p *Plugin) assessTOFU(ctx context.Context, agentID string) error {
	_, err := p.store.GetAgentInfo(ctx, &agentstorev1.GetAgentInfoRequest{AgentId: agentID})
	switch st := status.Convert(err); st.Code() {
	case codes.NotFound:
		return nil
	case codes.OK:
		p.logger.Error("Attestation data has already been used to attest an agent", "spiffe_id", agentID)
		return status.Error(codes.PermissionDenied, "attestation data has already been used to attest an agent")
	default:
		return status.Errorf(st.Code(), "unable to get agent info: %s", st.Message())
	}
}

func selectorValues(m common.Machine) []string {
	values := []string{
		"project:" + m.ProjectName,
		"machine-name:" + m.MachineName,
		"machine-id:" + m.MachineID,
		"sa:" + m.ServiceAccount,
	}
	if m.Zone != "" {
		values = append(values, "zone:"+m.Zone)
	}
	if m.ServiceAccountEmail != "" {
		values = append(values, "sa-email:"+m.ServiceAccountEmail)
	}
	return values
}

// Configure implements the config service.
func (p *Plugin) Configure(_ context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	config, err := p.buildConfig(req.CoreConfiguration, req.HclConfiguration)
	if err != nil {
		return nil, err
	}

	p.mtx.Lock()
	p.config = config
	p.mtx.Unlock()
	return &configv1.ConfigureResponse{}, nil
}

// Validate implements the config service.
func (p *Plugin) Validate(_ context.Context, req *configv1.ValidateRequest) (*configv1.ValidateResponse, error) {
	_, err := p.buildConfig(req.CoreConfiguration, req.HclConfiguration)
	resp := &configv1.ValidateResponse{Valid: err == nil}
	if err != nil {
		resp.Notes = []string{err.Error()}
	}
	return resp, nil
}

func (p *Plugin) buildConfig(core *configv1.CoreConfiguration, hclText string) (*Config, error) {
	config := new(Config)
	if err := hcl.Decode(config, hclText); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "unable to decode configuration: %v", err)
	}

	td, err := spiffeid.TrustDomainFromString(core.GetTrustDomain())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid trust domain: %v", err)
	}
	config.trustDomain = td

	if len(config.ProjectAllowList) == 0 {
		return nil, status.Error(codes.InvalidArgument, "project_allow_list is required")
	}
	for _, project := range config.ProjectAllowList {
		name := strings.TrimPrefix(project, "projects/")
		if name == "" || strings.Contains(name, "/") {
			return nil, status.Errorf(codes.InvalidArgument, "project_allow_list entry %q is not a project name", project)
		}
		config.projects = append(config.projects, name)
	}

	if config.AgentPathTemplate == "" {
		config.AgentPathTemplate = common.DefaultAgentPathTemplate
	}
	config.pathTmpl, err = common.ParseAgentPathTemplate(config.AgentPathTemplate)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "failed to parse agent path template %q: %v", config.AgentPathTemplate, err)
	}
	if config.CanReattest {
		if err := checkAgentPathTemplate(td, config.pathTmpl); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "agent path template %q cannot be used with can_reattest: %v", config.AgentPathTemplate, err)
		}
	}

	if config.Audience == "" {
		config.Audience = common.DefaultAudience
	}
	if config.Issuer == "" {
		config.Issuer = idtoken.DefaultIssuer
	}
	if err := checkIssuer(config.Issuer); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "issuer %q: %v", config.Issuer, err)
	}
	config.validator = idtoken.NewValidator(
		idtoken.WithIssuer(config.Issuer),
		idtoken.WithHTTPClient(p.httpClient),
	)

	return config, nil
}

// checkMachineAgentID requires that the last path segment of the agent ID is
// the machine ID. Without the trust on first use check, a shared agent ID lets
// one machine attest as another and get the identities that registration
// entries give to it. Machine IDs are unique, so an agent ID that ends with
// the machine ID belongs to one machine only, for every template.
func checkMachineAgentID(id spiffeid.ID, machineID string) error {
	path := id.Path()
	if machineID == "" || path[strings.LastIndex(path, "/")+1:] != machineID {
		return errors.New("the agent ID must end with the machine ID")
	}
	return nil
}

// checkAgentPathTemplate refuses at configuration a template that fails
// checkMachineAgentID for a sample machine. Attest applies the check to every
// machine, so a template that passes here can still be refused there.
func checkAgentPathTemplate(td spiffeid.TrustDomain, tmpl *common.AgentPathTemplate) error {
	machine := common.Machine{
		ProjectName:    "project",
		MachineName:    "machine",
		MachineID:      "00000000-0000-0000-0000-000000000001",
		Zone:           "zone",
		ServiceAccount: "service-account",
	}
	id, err := common.MakeAgentID(td, tmpl, machine)
	if err != nil {
		return err
	}
	return checkMachineAgentID(id, machine.MachineID)
}

// checkIssuer refuses an issuer that the SDK validator would only refuse when
// the first token arrives: one not served over https. A loopback issuer is
// allowed, as the validator allows it for tests and local setups.
func checkIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		return nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback()) {
		return nil
	}
	return errors.New("must use https")
}

func (p *Plugin) getConfig() (*Config, error) {
	p.mtx.RLock()
	defer p.mtx.RUnlock()
	if p.config == nil {
		return nil, status.Error(codes.FailedPrecondition, "not configured")
	}
	return p.config, nil
}
