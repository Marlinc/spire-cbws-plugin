// Package agent implements the agent side of the cbws_mit node attestor. It
// fetches a machine ID token from the CBWS metadata server and sends it to the
// server as the attestation payload.
package agent

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/hcl"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/marlinc/spire-cbws-plugin/pkg/common"
)

const (
	defaultMetadataURL = "http://169.254.169.254"
	identityPath       = "/cbws/core/identity"

	// maxTokenSize bounds the response body read from the metadata server.
	maxTokenSize = 64 * 1024
)

// Config is the HCL configuration of the agent plugin.
type Config struct {
	// MetadataURL is the base URL of the metadata server.
	MetadataURL string `hcl:"metadata_url"`
	// Audience is the aud claim to request. It must match the server.
	Audience string `hcl:"audience"`
}

// Plugin is the agent node attestor.
type Plugin struct {
	nodeattestorv1.UnimplementedNodeAttestorServer
	configv1.UnimplementedConfigServer

	mtx    sync.RWMutex
	config *Config
	logger hclog.Logger

	httpClient *http.Client
}

// New returns an unconfigured agent plugin.
func New() *Plugin {
	return &Plugin{
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

// SetLogger implements pluginsdk.NeedsLogger.
func (p *Plugin) SetLogger(logger hclog.Logger) {
	p.logger = logger
}

// AidAttestation sends the machine ID token as the attestation payload.
func (p *Plugin) AidAttestation(stream nodeattestorv1.NodeAttestor_AidAttestationServer) error {
	config, err := p.getConfig()
	if err != nil {
		return err
	}

	token, err := p.fetchToken(stream.Context(), config)
	if err != nil {
		return status.Errorf(codes.Internal, "unable to retrieve machine identity token: %v", err)
	}

	return stream.Send(&nodeattestorv1.PayloadOrChallengeResponse{
		Data: &nodeattestorv1.PayloadOrChallengeResponse_Payload{
			Payload: token,
		},
	})
}

// Configure implements the config service.
func (p *Plugin) Configure(_ context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	config, err := buildConfig(req.HclConfiguration)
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
	if config.MetadataURL == "" {
		config.MetadataURL = defaultMetadataURL
	}
	if config.Audience == "" {
		config.Audience = common.DefaultAudience
	}
	if _, err := url.Parse(config.MetadataURL); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "metadata_url is not a valid URL: %v", err)
	}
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

// identityURL returns the URL of the ID token endpoint. format=full adds the
// machine claims that the server attests against. include_email adds the
// service account email for the sa-email selector.
func identityURL(config *Config) (string, error) {
	u, err := url.Parse(config.MetadataURL)
	if err != nil {
		return "", err
	}
	u = u.JoinPath(identityPath)
	q := url.Values{}
	q.Set("audience", config.Audience)
	q.Set("format", "full")
	q.Set("include_email", "true")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (p *Plugin) fetchToken(ctx context.Context, config *Config) ([]byte, error) {
	u, err := identityURL(config)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenSize))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("metadata server returned %d: %s", resp.StatusCode, body)
	}
	if len(body) == 0 {
		return nil, fmt.Errorf("metadata server returned an empty token")
	}
	return body, nil
}
