package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	"github.com/spiffe/spire-plugin-sdk/plugintest"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeSource struct {
	token string
	err   error
}

func (s fakeSource) Token() (*oauth2.Token, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &oauth2.Token{AccessToken: s.token}, nil
}

// serve configures the plugin with hcl. It returns the client and the
// audience the plugin asked its token source for.
func serve(t *testing.T, hcl string, source oauth2.TokenSource) (*nodeattestorv1.NodeAttestorPluginClient, *string) {
	t.Helper()
	var audience string
	p := New()
	p.newTokenSource = func(_ context.Context, aud string) oauth2.TokenSource {
		audience = aud
		return source
	}

	client := new(nodeattestorv1.NodeAttestorPluginClient)
	configClient := new(configv1.ConfigServiceClient)
	plugintest.ServeInBackground(t, plugintest.Config{
		PluginServer:   nodeattestorv1.NodeAttestorPluginServer(p),
		PluginClient:   client,
		ServiceServers: []pluginsdk.ServiceServer{configv1.ConfigServiceServer(p)},
		ServiceClients: []pluginsdk.ServiceClient{configClient},
	})
	_, err := configClient.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "example.org"},
		HclConfiguration:  hcl,
	})
	require.NoError(t, err)
	return client, &audience
}

func TestAidAttestationSendsToken(t *testing.T) {
	client, audience := serve(t, ``, fakeSource{token: "header.payload.signature"})
	assert.Equal(t, "spire-cbws-node-attestor", *audience)

	stream, err := client.AidAttestation(context.Background())
	require.NoError(t, err)
	resp, err := stream.Recv()
	require.NoError(t, err)
	assert.Equal(t, []byte("header.payload.signature"), resp.GetPayload())
}

func TestAidAttestationCustomAudience(t *testing.T) {
	_, audience := serve(t, `audience = "spire://prod"`, fakeSource{token: "t"})
	assert.Equal(t, "spire://prod", *audience)
}

func TestAidAttestationTokenError(t *testing.T) {
	client, _ := serve(t, ``, fakeSource{err: errors.New("the machine has no service account")})
	stream, err := client.AidAttestation(context.Background())
	require.NoError(t, err)
	_, err = stream.Recv()
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, err.Error(), "no service account")
}
