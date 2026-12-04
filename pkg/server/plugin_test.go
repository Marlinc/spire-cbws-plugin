package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	"github.com/spiffe/spire-plugin-sdk/plugintest"
	agentstorev1 "github.com/spiffe/spire-plugin-sdk/proto/spire/hostservice/server/agentstore/v1"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/marlinc/spire-cbws-plugin/pkg/common"
)

const (
	testProject   = "example-project"
	testMachineID = "57727f16-4565-4346-8fd7-49c40e96bb25"
	testSA        = "12b57242-3882-43c8-b5d0-4bd408990d27"
	testKeyID     = "key-1"
)

type fakeAgentStore struct {
	agentstorev1.UnimplementedAgentStoreServer
	attested map[string]bool
}

func (s *fakeAgentStore) GetAgentInfo(_ context.Context, req *agentstorev1.GetAgentInfoRequest) (*agentstorev1.GetAgentInfoResponse, error) {
	if s.attested[req.AgentId] {
		return &agentstorev1.GetAgentInfoResponse{Info: &agentstorev1.AgentInfo{AgentId: req.AgentId}}, nil
	}
	return nil, status.Error(codes.NotFound, "no such agent")
}

type fixture struct {
	key    *rsa.PrivateKey
	client *nodeattestorv1.NodeAttestorPluginClient
	store  *fakeAgentStore
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	jwksServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &key.PublicKey, KeyID: testKeyID, Algorithm: string(jose.RS256), Use: "sig",
		}}})
	}))
	t.Cleanup(jwksServer.Close)

	p := New()
	p.httpClient = jwksServer.Client()

	f := &fixture{
		key:    key,
		client: new(nodeattestorv1.NodeAttestorPluginClient),
		store:  &fakeAgentStore{attested: map[string]bool{}},
	}
	configClient := new(configv1.ConfigServiceClient)
	plugintest.ServeInBackground(t, plugintest.Config{
		PluginServer:       nodeattestorv1.NodeAttestorPluginServer(p),
		PluginClient:       f.client,
		ServiceServers:     []pluginsdk.ServiceServer{configv1.ConfigServiceServer(p)},
		ServiceClients:     []pluginsdk.ServiceClient{configClient},
		HostServiceServers: []pluginsdk.ServiceServer{agentstorev1.AgentStoreServiceServer(f.store)},
	})

	_, err = configClient.Configure(context.Background(), &configv1.ConfigureRequest{
		CoreConfiguration: &configv1.CoreConfiguration{TrustDomain: "example.org"},
		HclConfiguration: `
			project_allow_list = ["projects/` + testProject + `"]
			jwks_url = "` + jwksServer.URL + `/.well-known/jwks.json"
		`,
	})
	require.NoError(t, err)
	return f
}

// validClaims mirrors a token from the metadata server, requested with
// format=full.
func validClaims() common.IdentityToken {
	now := time.Now()
	return common.IdentityToken{
		Claims: jwt.Claims{
			Issuer:   common.DefaultIssuer,
			Subject:  testSA,
			Audience: jwt.Audience{common.DefaultAudience},
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(now.Add(5 * time.Minute)),
			ID:       "8fe24aed-ef75-4b15-adf4-ab5f275cf912",
		},
		AuthorizedParty: testSA,
		CBWS: common.CBWS{
			Service: common.ComputeService,
			Claims: common.MachineClaims{
				CreateTime: "2026-11-20T21:36:57Z",
				Machine:    "projects/" + testProject + "/machines/web-1",
				MachineID:  testMachineID,
				Project:    "projects/" + testProject,
				Zone:       "nl-ein-2",
			},
			Impersonation: common.Impersonation{Caller: common.Principal{
				Email: common.ComputeServiceAgent(testProject),
				ID:    "0e28a1ce-f0c5-4d9f-ad0e-488a0c874e36",
			}},
		},
	}
}

func sign(t *testing.T, key any, alg jose.SignatureAlgorithm, claims any) []byte {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), testKeyID))
	require.NoError(t, err)
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return []byte(raw)
}

func (f *fixture) attest(t *testing.T, payload []byte) (*nodeattestorv1.AttestResponse, error) {
	t.Helper()
	stream, err := f.client.Attest(context.Background())
	require.NoError(t, err)
	require.NoError(t, stream.Send(&nodeattestorv1.AttestRequest{
		Request: &nodeattestorv1.AttestRequest_Payload{Payload: payload},
	}))
	return stream.Recv()
}

func TestAttestSuccess(t *testing.T) {
	f := newFixture(t)
	claims := validClaims()
	claims.Email = "web@example-project.iam-sa.cbws.xyz"

	resp, err := f.attest(t, sign(t, f.key, jose.RS256, claims))
	require.NoError(t, err)

	attrs := resp.GetAgentAttributes()
	require.NotNil(t, attrs)
	assert.Equal(t, "spiffe://example.org/spire/agent/cbws_iit/"+testProject+"/"+testMachineID, attrs.SpiffeId)
	assert.ElementsMatch(t, []string{
		"project:" + testProject,
		"zone:nl-ein-2",
		"machine-name:web-1",
		"machine-id:" + testMachineID,
		"sa:" + testSA,
		"sa-email:web@example-project.iam-sa.cbws.xyz",
	}, attrs.SelectorValues)
	assert.False(t, attrs.CanReattest)
}

func TestAttestRejects(t *testing.T) {
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	tests := []struct {
		name    string
		mutate  func(*common.IdentityToken)
		key     func(f *fixture) any
		alg     jose.SignatureAlgorithm
		code    codes.Code
		message string
	}{
		{
			name:    "wrong audience",
			mutate:  func(c *common.IdentityToken) { c.Audience = jwt.Audience{"someone-else"} },
			code:    codes.PermissionDenied,
			message: "invalid audience",
		},
		{
			name:    "wrong issuer",
			mutate:  func(c *common.IdentityToken) { c.Issuer = "https://evil.example/" },
			code:    codes.PermissionDenied,
			message: "invalid issuer",
		},
		{
			name: "expired",
			mutate: func(c *common.IdentityToken) {
				c.IssuedAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
				c.Expiry = jwt.NewNumericDate(time.Now().Add(-10 * time.Minute))
			},
			code:    codes.PermissionDenied,
			message: "token is expired",
		},
		{
			name:    "no expiry",
			mutate:  func(c *common.IdentityToken) { c.Expiry = nil },
			code:    codes.PermissionDenied,
			message: "no exp claim",
		},
		{
			name:    "not issued by compute",
			mutate:  func(c *common.IdentityToken) { c.CBWS.Service = "iam.cbws.cloud" },
			code:    codes.PermissionDenied,
			message: "token service",
		},
		{
			name: "plain service account token",
			mutate: func(c *common.IdentityToken) {
				c.CBWS = common.CBWS{}
			},
			code:    codes.PermissionDenied,
			message: "not a machine identity token",
		},
		{
			name: "minted by another project's service agent",
			mutate: func(c *common.IdentityToken) {
				c.CBWS.Impersonation.Caller.Email = common.ComputeServiceAgent("other-project")
			},
			code:    codes.PermissionDenied,
			message: "Compute service agent",
		},
		{
			name: "machine outside its project",
			mutate: func(c *common.IdentityToken) {
				c.CBWS.Claims.Machine = "projects/other-project/machines/web-1"
			},
			code:    codes.PermissionDenied,
			message: "is not a machine in project",
		},
		{
			name: "project not allowed",
			mutate: func(c *common.IdentityToken) {
				c.CBWS.Claims.Project = "projects/other-project"
				c.CBWS.Claims.Machine = "projects/other-project/machines/web-1"
				c.CBWS.Impersonation.Caller.Email = common.ComputeServiceAgent("other-project")
			},
			code:    codes.PermissionDenied,
			message: "not in the allow list",
		},
		{
			name:    "signed by an unknown key",
			key:     func(*fixture) any { return otherKey },
			code:    codes.InvalidArgument,
			message: "signature",
		},
		{
			name:    "symmetric algorithm",
			key:     func(*fixture) any { return []byte("0123456789abcdef0123456789abcdef") },
			alg:     jose.HS256,
			code:    codes.InvalidArgument,
			message: "unable to parse",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			claims := validClaims()
			if tt.mutate != nil {
				tt.mutate(&claims)
			}
			var key any = f.key
			if tt.key != nil {
				key = tt.key(f)
			}
			alg := jose.RS256
			if tt.alg != "" {
				alg = tt.alg
			}

			_, err := f.attest(t, sign(t, key, alg, claims))
			require.Error(t, err)
			assert.Equal(t, tt.code, status.Code(err), err.Error())
			assert.Contains(t, err.Error(), tt.message)
		})
	}
}

func TestAttestRefusesSecondAttestation(t *testing.T) {
	f := newFixture(t)
	f.store.attested["spiffe://example.org/spire/agent/cbws_iit/"+testProject+"/"+testMachineID] = true

	_, err := f.attest(t, sign(t, f.key, jose.RS256, validClaims()))
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Contains(t, err.Error(), "already been used")
}

func TestAttestMissingPayload(t *testing.T) {
	f := newFixture(t)
	_, err := f.attest(t, nil)
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestConfigure(t *testing.T) {
	core := &configv1.CoreConfiguration{TrustDomain: "example.org"}
	tests := []struct {
		name    string
		hcl     string
		message string
	}{
		{name: "no allow list", hcl: ``, message: "project_allow_list is required"},
		{name: "bad project", hcl: `project_allow_list = ["projects/a/b"]`, message: "not a project name"},
		{name: "plain http jwks", hcl: `project_allow_list = ["p"]
			jwks_url = "http://accounts.cbws.cloud/jwks.json"`, message: "must use https"},
		{name: "bad template", hcl: `project_allow_list = ["p"]
			agent_path_template = "{{ .Nope"`, message: "failed to parse agent path template"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New().buildConfig(core, tt.hcl)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.message)
		})
	}

	config, err := New().buildConfig(core, `project_allow_list = ["p", "projects/q"]`)
	require.NoError(t, err)
	assert.Equal(t, []string{"p", "q"}, config.projects)
	assert.Equal(t, common.DefaultAudience, config.Audience)
}
