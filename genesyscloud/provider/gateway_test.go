package provider

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mypurecloud/platform-client-sdk-go/v204/platformclientv2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUnitGatewayURL(t *testing.T) {
	params := []*platformclientv2.PathParams{
		{PathName: "api", PathValue: " /gc-api/ "},
		{PathName: "login", PathValue: "gc-login"},
	}
	tests := []struct {
		name         string
		gw           *platformclientv2.GateWayConfiguration
		pathName     string
		extendedPath string
		want         string
	}{
		{
			name:         "api path param trimmed and custom port kept",
			gw:           &platformclientv2.GateWayConfiguration{Protocol: "https", Host: "gw.local", Port: "8443", PathParams: params},
			pathName:     "api",
			extendedPath: "/api/v2/users?pageSize=1",
			want:         "https://gw.local:8443/gc-api/api/v2/users?pageSize=1",
		},
		{
			name:         "login path param and port 443 omitted",
			gw:           &platformclientv2.GateWayConfiguration{Protocol: "https", Host: "gw.local", Port: "443", PathParams: params},
			pathName:     "login",
			extendedPath: "/oauth/token",
			want:         "https://gw.local/gc-login/oauth/token",
		},
		{
			name:         "port 80 omitted and no path params",
			gw:           &platformclientv2.GateWayConfiguration{Protocol: "http", Host: "gw.local", Port: "80"},
			pathName:     "api",
			extendedPath: "/api/v2/users",
			want:         "http://gw.local/api/v2/users",
		},
		{
			name:         "empty port omitted",
			gw:           &platformclientv2.GateWayConfiguration{Protocol: "https", Host: "gw.local"},
			pathName:     "api",
			extendedPath: "/api/v2/users",
			want:         "https://gw.local/api/v2/users",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := gatewayURL(tt.gw, tt.pathName, tt.extendedPath)
			require.NoError(t, err)
			assert.Equal(t, tt.want, u.String())
		})
	}
}

func TestUnitGatewayOrigin(t *testing.T) {
	tests := []struct {
		name string
		gw   *platformclientv2.GateWayConfiguration
		url  string
		want bool
	}{
		{"same origin", &platformclientv2.GateWayConfiguration{Protocol: "https", Host: "GW.local", Port: "8443"}, "https://gw.local:8443/x", true},
		{"default https port", &platformclientv2.GateWayConfiguration{Protocol: "https", Host: "gw.local", Port: "443"}, "https://gw.local/x", true},
		{"no port configured", &platformclientv2.GateWayConfiguration{Protocol: "https", Host: "gw.local"}, "https://gw.local:443/x", true},
		{"bracketed IPv6 host", &platformclientv2.GateWayConfiguration{Protocol: "https", Host: "[::1]", Port: "8443"}, "https://[::1]:8443/x", true},
		{"other port", &platformclientv2.GateWayConfiguration{Protocol: "https", Host: "gw.local", Port: "8443"}, "https://gw.local/x", false},
		{"other scheme", &platformclientv2.GateWayConfiguration{Protocol: "https", Host: "gw.local", Port: "443"}, "http://gw.local:443/x", false},
		{"other host", &platformclientv2.GateWayConfiguration{Protocol: "https", Host: "gw.local"}, "https://evil.local/x", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.url)
			require.NoError(t, err)
			assert.Equal(t, tt.want, isGatewayOrigin(tt.gw, u))
		})
	}
}

func TestUnitGatewayCredentialsStayWithTheirGateway(t *testing.T) {
	first, firstSeen := recordingServer(t, false, nil)
	second, secondSeen := recordingServer(t, false, nil)
	cfg := gatewayTestConfig(t, first, nil)

	// The SDK configuration now points at another gateway, e.g. after a config reload
	u, err := url.Parse(second.URL)
	require.NoError(t, err)
	cfg.GateWayConfiguration = &platformclientv2.GateWayConfiguration{Protocol: u.Scheme, Host: u.Hostname(), Port: u.Port()}

	_, err = cfg.APIClient.CallAPI(cfg.BasePath+"/api/v2/users", http.MethodGet, nil, nil, nil, nil, "", nil, "api")
	require.NoError(t, err)

	got := <-secondSeen
	assert.Empty(t, got.gatewayKey, "credentials configured for the first gateway must not go to another one")
	assert.Empty(t, firstSeen)
}

func TestUnitGatewayMTLSRefusesHTTPSProxy(t *testing.T) {
	pems := newTestMTLSPEMs(t)
	server, seen := mtlsGatewayServer(t, pems)
	tlsConfig, err := mtlsTLSConfig(pems.clientCert, pems.clientKey, pems.ca)
	require.NoError(t, err)
	cfg := gatewayTestConfigWithoutAuth(t, server)
	cfg.ProxyConfiguration = &platformclientv2.ProxyConfiguration{Protocol: "https", Host: "proxy.local", Port: "3129"}
	auth, err := newGatewayAuth(cfg, nil, tlsConfig)
	require.NoError(t, err)
	require.NoError(t, cfg.APIClient.SetHttpClient(newGatewayHTTPClient(cfg, auth)))

	_, err = NewHTTPClient(cfg).Get("https://api.mypurecloud.com/api/v2/organizations/me")

	assert.ErrorIs(t, err, errMTLSThroughHTTPSProxy)
	assert.Empty(t, seen)
}

// gatewayTestConfig returns an SDK config whose gateway points at the given test server, with gateway credentials
// (an X-Gateway-Key header and, if tlsConfig is set, mTLS) installed the way setupGateway installs them.
func gatewayTestConfig(t *testing.T, server *httptest.Server, tlsConfig *tls.Config) *platformclientv2.Configuration {
	t.Helper()
	cfg := gatewayTestConfigWithoutAuth(t, server)
	auth, err := newGatewayAuth(cfg, map[string]string{"X-Gateway-Key": "secret-key"}, tlsConfig)
	require.NoError(t, err)
	require.NoError(t, cfg.APIClient.SetHttpClient(newGatewayHTTPClient(cfg, auth)))
	return cfg
}

func gatewayTestConfigWithoutAuth(t *testing.T, server *httptest.Server) *platformclientv2.Configuration {
	t.Helper()
	u, err := url.Parse(server.URL)
	require.NoError(t, err)

	cfg := platformclientv2.NewConfiguration()
	cfg.BasePath = "https://api.mypurecloud.com"
	cfg.ProxyConfiguration = nil
	cfg.RetryConfiguration = nil
	cfg.GateWayConfiguration = &platformclientv2.GateWayConfiguration{
		Protocol: u.Scheme,
		Host:     u.Hostname(),
		Port:     u.Port(),
		PathParams: []*platformclientv2.PathParams{
			{PathName: "api", PathValue: "gc-api"},
			{PathName: "login", PathValue: "gc-login"},
		},
	}
	cfg.DefaultHeader = map[string]string{
		"User-Agent":    "test-agent",
		"Authorization": "should-not-win",
	}
	return cfg
}

type seenRequest struct {
	path, query, gatewayKey, authorization, userAgent string
}

func recordingServer(t *testing.T, tlsServer bool, configure func(*httptest.Server)) (*httptest.Server, chan seenRequest) {
	return recordingServerWithHandler(t, tlsServer, configure, nil)
}

// recordingServerWithHandler records each request; then calls next, if set, or answers 200.
func recordingServerWithHandler(t *testing.T, tlsServer bool, configure func(*httptest.Server), next http.HandlerFunc) (*httptest.Server, chan seenRequest) {
	t.Helper()
	seen := make(chan seenRequest, 4)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- seenRequest{
			path:          r.URL.Path,
			query:         r.URL.RawQuery,
			gatewayKey:    r.Header.Get("X-Gateway-Key"),
			authorization: r.Header.Get("Authorization"),
			userAgent:     r.Header.Get("User-Agent"),
		}
		if next != nil {
			next(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	server := httptest.NewUnstartedServer(handler)
	if configure != nil {
		configure(server)
	}
	if tlsServer {
		server.StartTLS()
	} else {
		server.Start()
	}
	t.Cleanup(server.Close)
	return server, seen
}

func TestUnitGatewayRoundTripperRewritesAPIRequests(t *testing.T) {
	server, seen := recordingServer(t, false, nil)
	cfg := gatewayTestConfig(t, server, nil)

	req, err := http.NewRequest(http.MethodGet, "https://api.mypurecloud.com/api/v2/users?pageSize=1", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer token")

	resp, err := NewHTTPClient(cfg).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	got := <-seen
	assert.Equal(t, "/gc-api/api/v2/users", got.path)
	assert.Equal(t, "pageSize=1", got.query)
	assert.Equal(t, "secret-key", got.gatewayKey, "gateway headers should be added")
	assert.Equal(t, "Bearer token", got.authorization, "the request's own headers must win over default headers")
	assert.Equal(t, "test-agent", got.userAgent, "default headers should be added")
	assert.Equal(t, "https://api.mypurecloud.com/api/v2/users?pageSize=1", req.URL.String(), "the caller's request must not be modified")
	assert.Empty(t, req.Header.Get("X-Gateway-Key"), "the caller's request must not be modified")
}

func TestUnitGatewayRoundTripperRewritesLoginRequests(t *testing.T) {
	server, seen := recordingServer(t, false, nil)
	cfg := gatewayTestConfig(t, server, nil)

	resp, err := NewHTTPClient(cfg).Post("https://login.mypurecloud.com/oauth/token", "application/x-www-form-urlencoded", nil)
	require.NoError(t, err)
	_ = resp.Body.Close()

	got := <-seen
	assert.Equal(t, "/gc-login/oauth/token", got.path)
	assert.Equal(t, "secret-key", got.gatewayKey)
}

func TestUnitGatewayRoundTripperRewritesWithoutCredentials(t *testing.T) {
	server, seen := recordingServer(t, false, nil)
	cfg := gatewayTestConfigWithoutAuth(t, server)

	resp, err := NewHTTPClient(cfg).Get("https://api.mypurecloud.com/api/v2/users")
	require.NoError(t, err)
	_ = resp.Body.Close()

	got := <-seen
	assert.Equal(t, "/gc-api/api/v2/users", got.path)
	assert.Empty(t, got.gatewayKey)
}

func TestUnitGatewayRoundTripperLeavesOtherHostsAlone(t *testing.T) {
	gateway, gatewaySeen := recordingServer(t, false, nil)
	other, otherSeen := recordingServer(t, false, nil)
	cfg := gatewayTestConfig(t, gateway, nil)

	resp, err := NewHTTPClient(cfg).Get(other.URL + "/presigned/object?sig=abc")
	require.NoError(t, err)
	_ = resp.Body.Close()

	got := <-otherSeen
	assert.Equal(t, "/presigned/object", got.path)
	assert.Equal(t, "sig=abc", got.query)
	assert.Empty(t, got.gatewayKey, "gateway headers must not go to third-party hosts")
	assert.Empty(t, got.authorization)
	assert.Empty(t, gatewaySeen, "non-Genesys requests must not be sent to the gateway")
}

func TestUnitGatewayRedirects(t *testing.T) {
	other, otherSeen := recordingServer(t, false, nil)
	var gatewayURLString string
	gateway, gatewaySeen := recordingServerWithHandler(t, false, nil, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gc-api/api/v2/elsewhere":
			// A different hostname: net/http ignores the port when deciding whether to forward Authorization
			http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+"/object", http.StatusFound)
		case "/gc-api/api/v2/relative":
			w.Header().Set("Location", "/gc-api/files/export.csv")
			w.WriteHeader(http.StatusFound)
		case "/gc-api/api/v2/moved":
			http.Redirect(w, r, gatewayURLString+"/gc-api/api/v2/new-home", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	gatewayURLString = gateway.URL
	cfg := gatewayTestConfig(t, gateway, nil)

	get := func(t *testing.T, path string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "https://api.mypurecloud.com"+path, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer token")
		resp, err := NewHTTPClient(cfg).Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
	}

	t.Run("redirect to another host carries no gateway credentials", func(t *testing.T) {
		get(t, "/api/v2/elsewhere")
		<-gatewaySeen
		got := <-otherSeen
		assert.Equal(t, "/object", got.path)
		assert.Empty(t, got.gatewayKey)
		assert.Empty(t, got.authorization)
	})

	t.Run("redirect within the gateway keeps credentials", func(t *testing.T) {
		get(t, "/api/v2/moved")
		<-gatewaySeen
		got := <-gatewaySeen
		assert.Equal(t, "/gc-api/api/v2/new-home", got.path)
		assert.Equal(t, "secret-key", got.gatewayKey)
		assert.Equal(t, "Bearer token", got.authorization)
	})

	t.Run("relative redirect resolves against the gateway URL", func(t *testing.T) {
		get(t, "/api/v2/relative")
		<-gatewaySeen
		got := <-gatewaySeen
		assert.Equal(t, "/gc-api/files/export.csv", got.path)
		assert.Equal(t, "secret-key", got.gatewayKey)
		assert.Equal(t, "Bearer token", got.authorization)
	})

	t.Run("SDK redirect to another host carries no gateway credentials", func(t *testing.T) {
		_, err := cfg.APIClient.CallAPI(cfg.BasePath+"/api/v2/elsewhere", http.MethodGet, nil,
			map[string]string{"Authorization": "Bearer token"}, nil, nil, "", nil, "api")
		require.NoError(t, err)
		got := <-gatewaySeen
		assert.Equal(t, "secret-key", got.gatewayKey)
		got = <-otherSeen
		assert.Empty(t, got.gatewayKey)
		assert.Empty(t, got.authorization)
	})
}

func TestUnitNewHTTPClientWithoutGatewayKeepsPlainTransport(t *testing.T) {
	cfg := platformclientv2.NewConfiguration()
	cfg.GateWayConfiguration = &platformclientv2.GateWayConfiguration{} // no host: gateway disabled

	_, ok := NewHTTPClient(cfg).Transport.(*http.Transport)
	assert.True(t, ok, "without a gateway host the client should use the plain proxy-aware transport")
}

func TestUnitNewHTTPClientWithGatewayReusesTransports(t *testing.T) {
	server, _ := recordingServer(t, false, nil)
	cfg := gatewayTestConfig(t, server, nil)

	first, ok := NewHTTPClient(cfg).Transport.(*gatewayRoundTripper)
	require.True(t, ok)
	second, ok := NewHTTPClient(cfg).Transport.(*gatewayRoundTripper)
	require.True(t, ok)

	assert.Same(t, first.direct, second.direct)
	assert.Same(t, first.auth, second.auth)
	assert.Same(t, gatewayAuthFor(cfg), first.auth)
}

func TestUnitGatewayRoundTripperUsesMTLS(t *testing.T) {
	pems := newTestMTLSPEMs(t)
	server, seen := mtlsGatewayServer(t, pems)

	t.Run("with client certificate", func(t *testing.T) {
		tlsConfig, err := mtlsTLSConfig(pems.clientCert, pems.clientKey, pems.ca)
		require.NoError(t, err)
		cfg := gatewayTestConfig(t, server, tlsConfig)
		resp, err := NewHTTPClient(cfg).Get("https://api.mypurecloud.com/api/v2/organizations/me")
		require.NoError(t, err)
		_ = resp.Body.Close()
		got := <-seen
		assert.Equal(t, "/gc-api/api/v2/organizations/me", got.path)
	})

	t.Run("client certificate from an untrusted CA is rejected", func(t *testing.T) {
		untrusted := newTestMTLSPEMs(t)
		tlsConfig, err := mtlsTLSConfig(untrusted.clientCert, untrusted.clientKey, pems.ca)
		require.NoError(t, err)
		cfg := gatewayTestConfig(t, server, tlsConfig)
		_, err = NewHTTPClient(cfg).Get("https://api.mypurecloud.com/api/v2/organizations/me")
		assert.Error(t, err)
		assert.Empty(t, seen, "the gateway must not accept the request")
	})

	t.Run("gateway certificate is verified", func(t *testing.T) {
		other := newTestMTLSPEMs(t)
		// other.ca does not sign the gateway's server certificate
		tlsConfig, err := mtlsTLSConfig(pems.clientCert, pems.clientKey, other.ca)
		require.NoError(t, err)
		cfg := gatewayTestConfig(t, server, tlsConfig)
		_, err = NewHTTPClient(cfg).Get("https://api.mypurecloud.com/api/v2/organizations/me")
		assert.ErrorContains(t, err, "certificate signed by unknown authority")
		assert.Empty(t, seen)
	})
}

type testMTLSPEMs struct {
	ca, serverCert, serverKey, clientCert, clientKey []byte
}

// newTestMTLSPEMs creates a CA plus a server certificate for 127.0.0.1 and a client certificate, all signed by the CA.
func newTestMTLSPEMs(t *testing.T) testMTLSPEMs {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	issue := func(serial int64, template *x509.Certificate) (certPEM, keyPEM []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		template.SerialNumber = big.NewInt(serial)
		template.NotBefore = time.Now().Add(-time.Hour)
		template.NotAfter = time.Now().Add(time.Hour)
		template.KeyUsage = x509.KeyUsageDigitalSignature
		der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
		require.NoError(t, err)
		keyDER, err := x509.MarshalECPrivateKey(key)
		require.NoError(t, err)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}

	serverCert, serverKey := issue(2, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "gateway"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	clientCert, clientKey := issue(3, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "terraform"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})

	return testMTLSPEMs{
		ca:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		serverCert: serverCert,
		serverKey:  serverKey,
		clientCert: clientCert,
		clientKey:  clientKey,
	}
}
