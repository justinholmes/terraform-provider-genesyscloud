package provider

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mypurecloud/platform-client-sdk-go/v204/platformclientv2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mtlsGatewayServer starts a TLS test server that requires a client certificate signed by the CA in pems.
func mtlsGatewayServer(t *testing.T, pems testMTLSPEMs) (*httptest.Server, chan seenRequest) {
	t.Helper()
	clientCAs := x509.NewCertPool()
	require.True(t, clientCAs.AppendCertsFromPEM(pems.ca))
	serverCert, err := tls.X509KeyPair(pems.serverCert, pems.serverKey)
	require.NoError(t, err)
	return recordingServer(t, true, func(s *httptest.Server) {
		s.TLS = &tls.Config{
			Certificates: []tls.Certificate{serverCert},
			ClientCAs:    clientCAs,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		}
	})
}

// sdkGatewayConfig configures a fresh SDK configuration from a provider gateway block pointing at server.
func sdkGatewayConfig(t *testing.T, server *httptest.Server, mtls map[string]interface{}) *platformclientv2.Configuration {
	t.Helper()
	testServer := gatewayTestConfigWithoutAuth(t, server).GateWayConfiguration
	gateway := map[string]interface{}{
		"host":     testServer.Host,
		"port":     testServer.Port,
		"protocol": testServer.Protocol,
		"path_params": []interface{}{
			map[string]interface{}{"path_name": "api", "path_value": "gc-api"},
		},
		"headers": []interface{}{
			map[string]interface{}{"name": "X-Gateway-Key", "value": "secret-key"},
		},
	}
	if mtls != nil {
		gateway["mtls"] = []interface{}{mtls}
	}
	data := gatewayProviderData(t, gateway)

	cfg := platformclientv2.NewConfiguration()
	cfg.BasePath = "https://api.mypurecloud.com"
	cfg.RetryConfiguration = nil
	require.False(t, setupGateway(data, cfg).HasError())
	return cfg
}

func callSDK(cfg *platformclientv2.Configuration) error {
	_, err := cfg.APIClient.CallAPI(cfg.BasePath+"/api/v2/organizations/me", http.MethodGet, nil,
		map[string]string{"Authorization": "Bearer token"}, nil, nil, "", nil, "api")
	return err
}

func TestUnitSDKGatewayCallsUseVerifiedMTLS(t *testing.T) {
	pems := newTestMTLSPEMs(t)
	server, seen := mtlsGatewayServer(t, pems)

	t.Run("trusted gateway certificate", func(t *testing.T) {
		cfg := sdkGatewayConfig(t, server, map[string]interface{}{
			"cert_content": string(pems.clientCert),
			"key_content":  string(pems.clientKey),
			"ca_content":   string(pems.ca),
		})
		assert.Nil(t, cfg.MTLSConfiguration, "the SDK's own mTLS skips server verification, so it must not be used")

		require.NoError(t, callSDK(cfg))
		got := <-seen
		assert.Equal(t, "/gc-api/api/v2/organizations/me", got.path)
		assert.Equal(t, "secret-key", got.gatewayKey)
		assert.Equal(t, "Bearer token", got.authorization)
	})

	t.Run("untrusted gateway certificate is rejected", func(t *testing.T) {
		other := newTestMTLSPEMs(t)
		cfg := sdkGatewayConfig(t, server, map[string]interface{}{
			"cert_content": string(pems.clientCert),
			"key_content":  string(pems.clientKey),
			"ca_content":   string(other.ca), // does not sign the gateway's server certificate
		})

		err := callSDK(cfg)
		assert.ErrorContains(t, err, "certificate signed by unknown authority")
		assert.Empty(t, seen, "the request must not reach a gateway whose certificate is not trusted")
	})

	t.Run("transports from the SDK cannot turn off verification", func(t *testing.T) {
		other := newTestMTLSPEMs(t)
		cfg := sdkGatewayConfig(t, server, map[string]interface{}{
			"cert_content": string(pems.clientCert),
			"key_content":  string(pems.clientKey),
			"ca_content":   string(other.ca),
		})
		// What the SDK's configureMTLS/configureTransport pass: the client certificate with verification turned off
		clientCert, err := tls.X509KeyPair(pems.clientCert, pems.clientKey)
		require.NoError(t, err)
		cfg.APIClient.GetHttpClient().SetTransport(&http.Transport{TLSClientConfig: &tls.Config{
			Certificates:       []tls.Certificate{clientCert},
			InsecureSkipVerify: true,
		}})

		err = callSDK(cfg)
		assert.ErrorContains(t, err, "certificate signed by unknown authority")
		assert.Empty(t, seen)
	})

	t.Run("environment proxy settings are kept", func(t *testing.T) {
		cfg := sdkGatewayConfig(t, server, map[string]interface{}{
			"cert_content": string(pems.clientCert),
			"key_content":  string(pems.clientKey),
			"ca_content":   string(pems.ca),
		})
		auth := gatewayAuthFor(cfg)
		require.NotNil(t, auth)
		require.NotNil(t, auth.transport.Proxy)
		req, err := http.NewRequest(http.MethodGet, server.URL, nil)
		require.NoError(t, err)
		got, err := auth.transport.Proxy(req)
		want, wantErr := http.ProxyFromEnvironment(req)
		assert.Equal(t, wantErr, err)
		assert.Equal(t, want, got, "without a proxy block the HTTP(S)_PROXY env vars should decide")
	})
}

func TestUnitSetupGatewayHeadersNotInDefaultHeader(t *testing.T) {
	data := gatewayProviderData(t, map[string]interface{}{
		"host":     "gw.local",
		"protocol": "https",
		"headers":  []interface{}{map[string]interface{}{"name": "X-Gateway-Key", "value": "secret-key"}},
	})
	cfg := platformclientv2.NewConfiguration()

	require.False(t, setupGateway(data, cfg).HasError())

	assert.NotContains(t, cfg.DefaultHeader, "X-Gateway-Key", "the SDK logs default headers unredacted")
	auth := gatewayAuthFor(cfg)
	require.NotNil(t, auth)
	assert.Equal(t, "secret-key", auth.headers["X-Gateway-Key"])
}

func TestUnitSDKDebugRedactsGatewayHeaders(t *testing.T) {
	data := gatewayProviderData(t, map[string]interface{}{
		"host":     "gw.local",
		"protocol": "https",
		"headers":  []interface{}{map[string]interface{}{"name": "X-Gateway-Key", "value": "secret-key"}},
	})
	require.False(t, setupGateway(data, platformclientv2.NewConfiguration()).HasError())

	src := http.Header{}
	src.Set("x-gateway-key", "secret-key")
	src.Set("Authorization", "Bearer token")
	src.Set("Content-Type", "application/json")

	got := cloneHTTPHeaderRedactAuth(src)

	assert.Equal(t, "[REDACTED]", got.Get("X-Gateway-Key"))
	assert.Equal(t, "[REDACTED]", got.Get("Authorization"))
	assert.Equal(t, "application/json", got.Get("Content-Type"))
	assert.Equal(t, "secret-key", src.Get("X-Gateway-Key"), "the source headers must not be modified")
}

func TestUnitCopyGatewaySettings(t *testing.T) {
	pems := newTestMTLSPEMs(t)
	data := gatewayProviderData(t, map[string]interface{}{
		"host":     "gw.local",
		"protocol": "https",
		"headers":  []interface{}{map[string]interface{}{"name": "X-Gateway-Key", "value": "secret-key"}},
		"mtls": []interface{}{map[string]interface{}{
			"cert_content": string(pems.clientCert),
			"key_content":  string(pems.clientKey),
			"ca_content":   string(pems.ca),
		}},
	})
	src := platformclientv2.NewConfiguration()
	src.ProxyConfiguration = &platformclientv2.ProxyConfiguration{Host: "proxy.local"}
	require.False(t, setupGateway(data, src).HasError())
	srcClient, ok := src.APIClient.GetHttpClient().(*gatewayHTTPClient)
	require.True(t, ok)

	dst := platformclientv2.NewConfiguration()
	CopyGatewaySettings(src, dst)

	assert.Same(t, src.ProxyConfiguration, dst.ProxyConfiguration)
	assert.Same(t, src.GateWayConfiguration, dst.GateWayConfiguration)
	dstClient, ok := dst.APIClient.GetHttpClient().(*gatewayHTTPClient)
	require.True(t, ok)
	assert.NotSame(t, srcClient, dstClient, "each configuration keeps its own SDK HTTP client")
	assert.Same(t, srcClient.auth, dstClient.auth)
}
