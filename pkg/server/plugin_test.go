package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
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
	issuer string
	client *nodeattestorv1.NodeAttestorPluginClient
	store  *fakeAgentStore
}

// newIssuer serves an OIDC discovery document and key set for key on a
// loopback address, which the SDK validator accepts without TLS.
func newIssuer(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	issuer := server.URL + "/"

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   issuer,
			"jwks_uri": server.URL + "/.well-known/jwks.json",
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kid": testKeyID,
			"kty": "RSA",
			"use": "sig",
			"alg": "RS256",
			"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	return issuer
}

func newFixture(t *testing.T, extraHCL string) *fixture {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	f := &fixture{
		key:    key,
		issuer: newIssuer(t, key),
		client: new(nodeattestorv1.NodeAttestorPluginClient),
		store:  &fakeAgentStore{attested: map[string]bool{}},
	}

	p := New()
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
			issuer = "` + f.issuer + `"
		` + extraHCL,
	})
	require.NoError(t, err)
	return f
}

// validClaims mirrors a token from the metadata server, requested with
// format=full.
func (f *fixture) validClaims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss": f.issuer,
		"sub": testSA,
		"azp": testSA,
		"aud": common.DefaultAudience,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
		"jti": "8fe24aed-ef75-4b15-adf4-ab5f275cf912",
		"cbws": map[string]any{
			"service": "compute.cbws.cloud",
			"claims": map[string]any{
				"create_time": "2026-11-20T21:36:57Z",
				"machine":     "projects/" + testProject + "/machines/web-1",
				"machine_id":  testMachineID,
				"project":     "projects/" + testProject,
				"zone":        "nl-ein-2",
			},
			"impersonation": map[string]any{
				"caller": map[string]any{
					"email": "service-" + testProject + "@compute.agent.cbws.cloud",
					"id":    "0e28a1ce-f0c5-4d9f-ad0e-488a0c874e36",
				},
			},
		},
	}
}

func cbwsClaims(c jwt.MapClaims) map[string]any {
	return c["cbws"].(map[string]any)
}

func machineClaims(c jwt.MapClaims) map[string]any {
	return cbwsClaims(c)["claims"].(map[string]any)
}

func sign(t *testing.T, method jwt.SigningMethod, key any, claims jwt.MapClaims) []byte {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = testKeyID
	raw, err := token.SignedString(key)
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
	f := newFixture(t, "")
	claims := f.validClaims()
	claims["email"] = "web@example-project.iam-sa.cbws.xyz"

	resp, err := f.attest(t, sign(t, jwt.SigningMethodRS256, f.key, claims))
	require.NoError(t, err)

	attrs := resp.GetAgentAttributes()
	require.NotNil(t, attrs)
	assert.Equal(t, "spiffe://example.org/spire/agent/cbws_mit/"+testProject+"/"+testMachineID, attrs.SpiffeId)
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

func TestAttestWithoutZoneOrEmail(t *testing.T) {
	f := newFixture(t, "")
	claims := f.validClaims()
	delete(machineClaims(claims), "zone")

	resp, err := f.attest(t, sign(t, jwt.SigningMethodRS256, f.key, claims))
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		"project:" + testProject,
		"machine-name:web-1",
		"machine-id:" + testMachineID,
		"sa:" + testSA,
	}, resp.GetAgentAttributes().SelectorValues)
}

func TestAttestRejects(t *testing.T) {
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	tests := []struct {
		name    string
		mutate  func(jwt.MapClaims)
		method  jwt.SigningMethod
		key     func(f *fixture) any
		message string
	}{
		{
			name:    "wrong audience",
			mutate:  func(c jwt.MapClaims) { c["aud"] = "someone-else" },
			message: "audience",
		},
		{
			name:    "wrong issuer",
			mutate:  func(c jwt.MapClaims) { c["iss"] = "https://evil.example/" },
			message: "issuer",
		},
		{
			name: "expired",
			mutate: func(c jwt.MapClaims) {
				c["iat"] = time.Now().Add(-time.Hour).Unix()
				c["exp"] = time.Now().Add(-10 * time.Minute).Unix()
			},
			message: "expired",
		},
		{
			name:    "no expiry",
			mutate:  func(c jwt.MapClaims) { delete(c, "exp") },
			message: "exp",
		},
		{
			name:    "not attested by compute",
			mutate:  func(c jwt.MapClaims) { cbwsClaims(c)["service"] = "iam.cbws.cloud" },
			message: "not trusted",
		},
		{
			name:    "plain service account token",
			mutate:  func(c jwt.MapClaims) { delete(c, "cbws") },
			message: "no attested claims",
		},
		{
			name:    "machine outside its project",
			mutate:  func(c jwt.MapClaims) { machineClaims(c)["machine"] = "projects/other-project/machines/web-1" },
			message: "is not a machine in project",
		},
		{
			name:    "no machine ID",
			mutate:  func(c jwt.MapClaims) { delete(machineClaims(c), "machine_id") },
			message: "not a machine identity token",
		},
		{
			name: "project not allowed",
			mutate: func(c jwt.MapClaims) {
				machineClaims(c)["project"] = "projects/other-project"
				machineClaims(c)["machine"] = "projects/other-project/machines/web-1"
			},
			message: "not in the allow list",
		},
		{
			name:    "signed by an unknown key",
			key:     func(*fixture) any { return otherKey },
			message: "verification error",
		},
		{
			name:    "symmetric algorithm",
			method:  jwt.SigningMethodHS256,
			key:     func(*fixture) any { return []byte("0123456789abcdef0123456789abcdef") },
			message: "signing method HS256 is invalid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, "")
			claims := f.validClaims()
			if tt.mutate != nil {
				tt.mutate(claims)
			}
			var key any = f.key
			if tt.key != nil {
				key = tt.key(f)
			}
			var method jwt.SigningMethod = jwt.SigningMethodRS256
			if tt.method != nil {
				method = tt.method
			}

			_, err := f.attest(t, sign(t, method, key, claims))
			require.Error(t, err)
			assert.Equal(t, codes.PermissionDenied, status.Code(err), err.Error())
			assert.Contains(t, err.Error(), tt.message)
		})
	}
}

func TestAttestRefusesSecondAttestation(t *testing.T) {
	f := newFixture(t, "")
	f.store.attested["spiffe://example.org/spire/agent/cbws_mit/"+testProject+"/"+testMachineID] = true

	_, err := f.attest(t, sign(t, jwt.SigningMethodRS256, f.key, f.validClaims()))
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Contains(t, err.Error(), "already been used")
}

func TestAttestReattest(t *testing.T) {
	f := newFixture(t, `can_reattest = true`)
	f.store.attested["spiffe://example.org/spire/agent/cbws_mit/"+testProject+"/"+testMachineID] = true

	resp, err := f.attest(t, sign(t, jwt.SigningMethodRS256, f.key, f.validClaims()))
	require.NoError(t, err)

	attrs := resp.GetAgentAttributes()
	require.NotNil(t, attrs)
	assert.Equal(t, "spiffe://example.org/spire/agent/cbws_mit/"+testProject+"/"+testMachineID, attrs.SpiffeId)
	assert.True(t, attrs.CanReattest)
}

// A template can pass the configuration check for its sample machine and
// still give other machines a shared agent ID. Attest refuses those.
func TestAttestReattestRefusesSharedAgentID(t *testing.T) {
	f := newFixture(t, `can_reattest = true
		agent_path_template = "/cbws_mit/{{ if eq .ProjectName \"project\" }}{{ .MachineID }}{{ else }}shared{{ end }}"`)

	_, err := f.attest(t, sign(t, jwt.SigningMethodRS256, f.key, f.validClaims()))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must end with the machine ID")
}

func TestAttestReattestStillValidatesToken(t *testing.T) {
	f := newFixture(t, `can_reattest = true`)
	claims := f.validClaims()
	cbwsClaims(claims)["service"] = "iam.cbws.cloud"

	_, err := f.attest(t, sign(t, jwt.SigningMethodRS256, f.key, claims))
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestAttestMissingPayload(t *testing.T) {
	f := newFixture(t, "")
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
		{name: "plain http issuer", hcl: `project_allow_list = ["p"]
			issuer = "http://accounts.cbws.cloud/"`, message: "must use https"},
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
	assert.Equal(t, "https://accounts.cbws.cloud/", config.Issuer)
	assert.False(t, config.CanReattest)
}

func TestConfigureReattestNeedsUniqueAgentID(t *testing.T) {
	core := &configv1.CoreConfiguration{TrustDomain: "example.org"}

	_, err := New().buildConfig(core, `project_allow_list = ["p"]
		can_reattest = true
		agent_path_template = "/{{ .PluginName }}/{{ .ProjectName }}/{{ .MachineName }}"`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must end with the machine ID")

	_, err = New().buildConfig(core, `project_allow_list = ["p"]
		can_reattest = true
		agent_path_template = "/{{ .PluginName }}/{{ .MachineID }}/{{ .MachineName }}"`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must end with the machine ID")

	_, err = New().buildConfig(core, `project_allow_list = ["p"]
		agent_path_template = "/{{ .PluginName }}/{{ .ProjectName }}/{{ .MachineName }}"`)
	require.NoError(t, err)

	config, err := New().buildConfig(core, `project_allow_list = ["p"]
		can_reattest = true`)
	require.NoError(t, err)
	assert.True(t, config.CanReattest)
}
