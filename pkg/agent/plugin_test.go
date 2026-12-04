package agent_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	"github.com/spiffe/spire-plugin-sdk/plugintest"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/agent/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/marlinc/spire-cbws-plugin/pkg/agent"
)

func serve(t *testing.T, hcl string) *nodeattestorv1.NodeAttestorPluginClient {
	t.Helper()
	p := agent.New()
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
	return client
}

func TestAidAttestationSendsToken(t *testing.T) {
	metadata := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/cbws/core/identity", r.URL.Path)
		assert.Equal(t, "spire-cbws-node-attestor", r.URL.Query().Get("audience"))
		assert.Equal(t, "full", r.URL.Query().Get("format"))
		assert.Equal(t, "true", r.URL.Query().Get("include_email"))
		_, _ = w.Write([]byte("header.payload.signature"))
	}))
	defer metadata.Close()

	client := serve(t, `metadata_url = "`+metadata.URL+`"`)
	stream, err := client.AidAttestation(context.Background())
	require.NoError(t, err)
	resp, err := stream.Recv()
	require.NoError(t, err)
	assert.Equal(t, []byte("header.payload.signature"), resp.GetPayload())
}

func TestAidAttestationCustomAudience(t *testing.T) {
	metadata := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "spire://prod", r.URL.Query().Get("audience"))
		_, _ = w.Write([]byte("t"))
	}))
	defer metadata.Close()

	client := serve(t, `metadata_url = "`+metadata.URL+`"
		audience = "spire://prod"`)
	stream, err := client.AidAttestation(context.Background())
	require.NoError(t, err)
	_, err = stream.Recv()
	require.NoError(t, err)
}

func TestAidAttestationMetadataError(t *testing.T) {
	metadata := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "machine has no service account", http.StatusNotFound)
	}))
	defer metadata.Close()

	client := serve(t, `metadata_url = "`+metadata.URL+`"`)
	stream, err := client.AidAttestation(context.Background())
	require.NoError(t, err)
	_, err = stream.Recv()
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, err.Error(), "404")
}
