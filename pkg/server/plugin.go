// Package server implements the server side of the cbws_iit node attestor. It
// verifies a machine ID token from the CBWS metadata server and derives the
// agent ID and selectors from its machine claims.
package server

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/hcl"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	agentstorev1 "github.com/spiffe/spire-plugin-sdk/proto/spire/hostservice/server/agentstore/v1"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/marlinc/spire-cbws-plugin/pkg/common"
)

const (
	defaultJWKSURL = "https://accounts.cbws.cloud/.well-known/jwks.json"
	clockLeeway    = time.Minute
)

// CBWS signs ID tokens with RS256 only, as its discovery document states in
// id_token_signing_alg_values_supported.
var allowedAlgorithms = []jose.SignatureAlgorithm{jose.RS256}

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
	// Issuer is the iss claim to require.
	Issuer string `hcl:"issuer"`
	// JWKSURL is where the token signing keys are published.
	JWKSURL string `hcl:"jwks_url"`

	trustDomain spiffeid.TrustDomain
	projects    []string
	pathTmpl    *common.AgentPathTemplate
	jwks        *jwksSource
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
	now        func() time.Time
}

// New returns an unconfigured server plugin.
func New() *Plugin {
	return &Plugin{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		now:        time.Now,
		logger:     hclog.NewNullLogger(),
	}
}

// SetLogger implements pluginsdk.NeedsLogger.
func (p *Plugin) SetLogger(logger hclog.Logger) {
	p.logger = logger
}

// BrokerHostServices implements pluginsdk.NeedsHostServices. The AgentStore
// host service is required to refuse a second attestation of the same agent
// ID.
func (p *Plugin) BrokerHostServices(broker pluginsdk.ServiceBroker) error {
	if !broker.BrokerClient(&p.store) {
		return status.Error(codes.Internal, "required AgentStore host service not available")
	}
	return nil
}

// Attest verifies the token in the attestation payload and returns the agent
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

	token, err := p.verifyToken(stream.Context(), config, string(payload))
	if err != nil {
		return err
	}

	claims := token.CBWS.Claims
	if !slices.Contains(config.projects, claims.ProjectName()) {
		return status.Errorf(codes.PermissionDenied, "identity token project %q is not in the allow list", claims.ProjectName())
	}

	id, err := common.MakeAgentID(config.trustDomain, config.pathTmpl, token)
	if err != nil {
		return status.Errorf(codes.Internal, "failed to create agent ID: %v", err)
	}

	if err := p.assessTOFU(stream.Context(), id.String()); err != nil {
		return err
	}

	return stream.Send(&nodeattestorv1.AttestResponse{
		Response: &nodeattestorv1.AttestResponse_AgentAttributes{
			AgentAttributes: &nodeattestorv1.AgentAttributes{
				SpiffeId:       id.String(),
				SelectorValues: selectorValues(token),
				CanReattest:    false,
			},
		},
	})
}

func (p *Plugin) verifyToken(ctx context.Context, config *Config, raw string) (common.IdentityToken, error) {
	var token common.IdentityToken

	parsed, err := jwt.ParseSigned(raw, allowedAlgorithms)
	if err != nil {
		return token, status.Errorf(codes.InvalidArgument, "unable to parse the identity token: %v", err)
	}
	if len(parsed.Headers) != 1 {
		return token, status.Error(codes.InvalidArgument, "identity token must have exactly one signature")
	}

	keys, err := config.jwks.keysFor(ctx, parsed.Headers[0].KeyID)
	if err != nil {
		return token, status.Errorf(codes.Unavailable, "unable to retrieve token signing keys: %v", err)
	}
	if err := parsed.Claims(keys, &token); err != nil {
		return token, status.Errorf(codes.InvalidArgument, "failed to validate the identity token signature: %v", err)
	}

	if token.Expiry == nil {
		return token, status.Error(codes.PermissionDenied, "identity token has no exp claim")
	}
	if err := token.ValidateWithLeeway(jwt.Expected{
		Issuer:      config.Issuer,
		AnyAudience: jwt.Audience{config.Audience},
		Time:        p.now(),
	}, clockLeeway); err != nil {
		return token, status.Errorf(codes.PermissionDenied, "failed to validate the identity token claims: %v", err)
	}
	if err := token.ValidateMachineClaims(); err != nil {
		return token, status.Errorf(codes.PermissionDenied, "identity token is not a machine identity token: %v", err)
	}
	return token, nil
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

func selectorValues(token common.IdentityToken) []string {
	c := token.CBWS.Claims
	values := []string{
		"project:" + c.ProjectName(),
		"zone:" + c.Zone,
		"machine-name:" + c.MachineName(),
		"machine-id:" + c.MachineID,
		"sa:" + token.Subject,
	}
	if token.Email != "" {
		values = append(values, "sa-email:"+token.Email)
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

	if config.Audience == "" {
		config.Audience = common.DefaultAudience
	}
	if config.Issuer == "" {
		config.Issuer = common.DefaultIssuer
	}
	if config.JWKSURL == "" {
		config.JWKSURL = defaultJWKSURL
	}
	if !strings.HasPrefix(config.JWKSURL, "https://") {
		return nil, status.Errorf(codes.InvalidArgument, "jwks_url %q must use https", config.JWKSURL)
	}
	config.jwks = newJWKSSource(config.JWKSURL, p.httpClient)

	return config, nil
}

func (p *Plugin) getConfig() (*Config, error) {
	p.mtx.RLock()
	defer p.mtx.RUnlock()
	if p.config == nil {
		return nil, status.Error(codes.FailedPrecondition, "not configured")
	}
	return p.config, nil
}
