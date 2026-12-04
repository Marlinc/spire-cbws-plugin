// Package agent implements the agent side of the cbws_mit node attestor. It
// gets a machine identity token from the CBWS metadata server through the CBWS
// SDK and sends it to the server as the attestation payload.
package agent

import (
	"context"
	"sync"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/hcl"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"go.cbws.cloud/sdk/oauth2/metadata"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/marlinc/spire-cbws-plugin/pkg/common"
)

// Config is the HCL configuration of the agent plugin.
type Config struct {
	// Audience is the aud claim to request. It must match the server.
	Audience string `hcl:"audience"`
}

// tokenSourceFunc returns the source of machine identity tokens for an
// audience.
type tokenSourceFunc func(ctx context.Context, audience string) oauth2.TokenSource

// metadataTokenSource requests full ID tokens, which carry the claims compute
// attests about the machine, with the service account email for the sa-email
// selector.
func metadataTokenSource(ctx context.Context, audience string) oauth2.TokenSource {
	return metadata.IDTokenSource(ctx, audience, metadata.WithFullFormat(), metadata.WithEmail())
}

// Plugin is the agent node attestor.
type Plugin struct {
	nodeattestorv1.UnimplementedNodeAttestorServer
	configv1.UnimplementedConfigServer

	mtx    sync.RWMutex
	source oauth2.TokenSource
	logger hclog.Logger

	newTokenSource tokenSourceFunc
}

// New returns an unconfigured agent plugin.
func New() *Plugin {
	return &Plugin{newTokenSource: metadataTokenSource}
}

// SetLogger implements pluginsdk.NeedsLogger.
func (p *Plugin) SetLogger(logger hclog.Logger) {
	p.logger = logger
}

// AidAttestation sends the machine identity token as the attestation payload.
func (p *Plugin) AidAttestation(stream nodeattestorv1.NodeAttestor_AidAttestationServer) error {
	source, err := p.getSource()
	if err != nil {
		return err
	}

	token, err := source.Token()
	if err != nil {
		return status.Errorf(codes.Internal, "unable to retrieve machine identity token: %v", err)
	}

	return stream.Send(&nodeattestorv1.PayloadOrChallengeResponse{
		Data: &nodeattestorv1.PayloadOrChallengeResponse_Payload{
			Payload: []byte(token.AccessToken),
		},
	})
}

// Configure implements the config service.
func (p *Plugin) Configure(_ context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	config, err := buildConfig(req.HclConfiguration)
	if err != nil {
		return nil, err
	}

	// The source outlives this call, so it is not bound to the request context.
	source := p.newTokenSource(context.Background(), config.Audience)

	p.mtx.Lock()
	p.source = source
	p.mtx.Unlock()
	return &configv1.ConfigureResponse{}, nil
}

// Validate implements the config service.
func (p *Plugin) Validate(_ context.Context, req *configv1.ValidateRequest) (*configv1.ValidateResponse, error) {
	_, err := buildConfig(req.HclConfiguration)
	resp := &configv1.ValidateResponse{Valid: err == nil}
	if err != nil {
		resp.Notes = []string{err.Error()}
	}
	return resp, nil
}

func buildConfig(hclText string) (*Config, error) {
	config := new(Config)
	if err := hcl.Decode(config, hclText); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "unable to decode configuration: %v", err)
	}
	if config.Audience == "" {
		config.Audience = common.DefaultAudience
	}
	return config, nil
}

func (p *Plugin) getSource() (oauth2.TokenSource, error) {
	p.mtx.RLock()
	defer p.mtx.RUnlock()
	if p.source == nil {
		return nil, status.Error(codes.FailedPrecondition, "not configured")
	}
	return p.source, nil
}
