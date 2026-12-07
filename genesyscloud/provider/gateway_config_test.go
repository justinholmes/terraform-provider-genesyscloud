package provider

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/mypurecloud/platform-client-sdk-go/v204/platformclientv2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func gatewayProviderData(t *testing.T, gateway map[string]interface{}) *schema.ResourceData {
	t.Helper()
	return testProviderConfigCustom(t, map[string]interface{}{
		"gateway": []interface{}{gateway},
	})
}

// requireClientCertificate asserts that cfg's gateway credentials present the given client certificate.
func requireClientCertificate(t *testing.T, cfg *platformclientv2.Configuration, certPEM, keyPEM []byte) {
	t.Helper()
	auth := gatewayAuthFor(cfg)
	require.NotNil(t, auth)
	require.NotNil(t, auth.transport.TLSClientConfig)
	want, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	require.Len(t, auth.transport.TLSClientConfig.Certificates, 1)
	assert.Equal(t, want.Certificate, auth.transport.TLSClientConfig.Certificates[0].Certificate)
	assert.False(t, auth.transport.TLSClientConfig.InsecureSkipVerify)
	assert.Nil(t, cfg.MTLSConfiguration, "the SDK's own mTLS skips server verification, so it must not be used")
}

func TestUnitSetupGatewayHeaders(t *testing.T) {
	data := gatewayProviderData(t, map[string]interface{}{
		"host":     "gw.local",
		"port":     "443",
		"protocol": "https",
		"headers": []interface{}{
			map[string]interface{}{"name": "x-gateway-key", "value": "secret-key"},
			map[string]interface{}{"name": "X-Tenant", "value": "acme"},
		},
	})
	cfg := platformclientv2.NewConfiguration()

	diags := setupGateway(data, cfg)

	require.False(t, diags.HasError(), "%v", diags)
	require.NotNil(t, cfg.GateWayConfiguration)
	assert.Equal(t, "gw.local", cfg.GateWayConfiguration.Host)
	auth := gatewayAuthFor(cfg)
	require.NotNil(t, auth)
	assert.Equal(t, map[string]string{"X-Gateway-Key": "secret-key", "X-Tenant": "acme"}, auth.headers)
	if auth.transport.TLSClientConfig != nil {
		assert.Empty(t, auth.transport.TLSClientConfig.Certificates)
	}
	assert.Nil(t, cfg.MTLSConfiguration)
	assert.NotContains(t, cfg.DefaultHeader, "X-Gateway-Key", "the SDK logs default headers unredacted")
}

func TestUnitSetupGatewayWithoutCredentialsKeepsSDKClient(t *testing.T) {
	data := gatewayProviderData(t, map[string]interface{}{"host": "gw.local", "protocol": "https"})
	cfg := platformclientv2.NewConfiguration()

	require.False(t, setupGateway(data, cfg).HasError())

	assert.Nil(t, gatewayAuthFor(cfg))
	_, isGatewayClient := cfg.APIClient.GetHttpClient().(*gatewayHTTPClient)
	assert.False(t, isGatewayClient, "plain gateway routing should keep the SDK's default client")
}

func TestUnitSetupGatewayCredentialsFollowTheGatewayInUse(t *testing.T) {
	data := testProviderConfigCustom(t, map[string]interface{}{
		"gateway": []interface{}{
			map[string]interface{}{
				"host": "gw-a.local", "protocol": "https",
				"headers": []interface{}{map[string]interface{}{"name": "X-Gateway-Key", "value": "secret-for-a"}},
			},
			map[string]interface{}{"host": "gw-b.local", "protocol": "https"},
		},
	})
	cfg := platformclientv2.NewConfiguration()

	require.False(t, setupGateway(data, cfg).HasError())

	// Which block wins depends on set ordering; either way, a's secret must only go with a's host
	switch cfg.GateWayConfiguration.Host {
	case "gw-a.local":
		require.NotNil(t, gatewayAuthFor(cfg))
		assert.Equal(t, "secret-for-a", gatewayAuthFor(cfg).headers["X-Gateway-Key"])
	case "gw-b.local":
		assert.Nil(t, gatewayAuthFor(cfg), "gw-a's credentials must not be sent to gw-b")
	default:
		t.Fatalf("unexpected gateway host %q", cfg.GateWayConfiguration.Host)
	}
}

func TestUnitSetupGatewayResetsCredentialsOnReconfigure(t *testing.T) {
	cfg := platformclientv2.NewConfiguration()
	withHeaders := gatewayProviderData(t, map[string]interface{}{
		"host": "gw-a.local", "protocol": "https",
		"headers": []interface{}{map[string]interface{}{"name": "X-Gateway-Key", "value": "secret-for-a"}},
	})
	require.False(t, setupGateway(withHeaders, cfg).HasError())
	require.NotNil(t, gatewayAuthFor(cfg))

	withoutHeaders := gatewayProviderData(t, map[string]interface{}{"host": "gw-b.local", "protocol": "https"})
	require.False(t, setupGateway(withoutHeaders, cfg).HasError())

	assert.Equal(t, "gw-b.local", cfg.GateWayConfiguration.Host)
	assert.Nil(t, gatewayAuthFor(cfg), "credentials from the earlier gateway must be dropped")
}

func TestUnitValidateGatewayHeaderName(t *testing.T) {
	tests := []struct {
		name    string
		header  string
		wantErr bool
	}{
		{"custom header", "X-Gateway-Key", false},
		{"authorization rejected", "Authorization", true},
		{"authorization rejected case-insensitively", "authorization", true},
		{"empty rejected", "", true},
		{"space rejected", "X Gateway", true},
		{"colon rejected", "X-Gateway:", true},
		{"host rejected", "host", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, errs := validateGatewayHeaderName(tt.header, "name")
			assert.Equal(t, tt.wantErr, len(errs) > 0, "%v", errs)
		})
	}
}

func TestUnitSetupGatewayMTLSFromContents(t *testing.T) {
	pems := newTestMTLSPEMs(t)
	data := gatewayProviderData(t, map[string]interface{}{
		"host":     "gw.local",
		"protocol": "https",
		"mtls": []interface{}{map[string]interface{}{
			"cert_content": string(pems.clientCert),
			"key_content":  string(pems.clientKey),
			"ca_content":   string(pems.ca),
		}},
	})
	cfg := platformclientv2.NewConfiguration()

	diags := setupGateway(data, cfg)

	require.False(t, diags.HasError(), "%v", diags)
	requireClientCertificate(t, cfg, pems.clientCert, pems.clientKey)
}

func writePEMFiles(t *testing.T, pems testMTLSPEMs) (cert, key, ca string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, content []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, content, 0o600))
		return path
	}
	return write("client.cert.pem", pems.clientCert), write("client.key.pem", pems.clientKey), write("ca.cert.pem", pems.ca)
}

func TestUnitSetupGatewayMTLSFromFiles(t *testing.T) {
	pems := newTestMTLSPEMs(t)
	cert, key, ca := writePEMFiles(t, pems)
	data := gatewayProviderData(t, map[string]interface{}{
		"host":     "gw.local",
		"protocol": "https",
		"mtls": []interface{}{map[string]interface{}{
			"cert_file": cert,
			"key_file":  key,
			"ca_file":   ca,
		}},
	})
	cfg := platformclientv2.NewConfiguration()

	diags := setupGateway(data, cfg)

	require.False(t, diags.HasError(), "%v", diags)
	requireClientCertificate(t, cfg, pems.clientCert, pems.clientKey)
}

func TestUnitSetupGatewayMTLSEnvironmentIsOnlyAFallback(t *testing.T) {
	pems := newTestMTLSPEMs(t)
	other := newTestMTLSPEMs(t)
	cert, key, ca := writePEMFiles(t, pems)

	t.Run("explicit files win over environment contents", func(t *testing.T) {
		t.Setenv("GENESYSCLOUD_GATEWAY_MTLS_CERT", string(other.clientCert))
		t.Setenv("GENESYSCLOUD_GATEWAY_MTLS_KEY", string(other.clientKey))
		t.Setenv("GENESYSCLOUD_GATEWAY_MTLS_CA", string(other.ca))
		data := gatewayProviderData(t, map[string]interface{}{
			"host":     "gw.local",
			"protocol": "https",
			"mtls": []interface{}{map[string]interface{}{
				"cert_file": cert,
				"key_file":  key,
				"ca_file":   ca,
			}},
		})
		cfg := platformclientv2.NewConfiguration()

		diags := setupGateway(data, cfg)

		require.False(t, diags.HasError(), "%v", diags)
		requireClientCertificate(t, cfg, pems.clientCert, pems.clientKey)
	})

	t.Run("environment used when the block sets nothing", func(t *testing.T) {
		t.Setenv("GENESYSCLOUD_GATEWAY_MTLS_CERT_FILE", cert)
		t.Setenv("GENESYSCLOUD_GATEWAY_MTLS_KEY", string(pems.clientKey))
		t.Setenv("GENESYSCLOUD_GATEWAY_MTLS_CA_FILE", ca)
		data := gatewayProviderData(t, map[string]interface{}{
			"host":     "gw.local",
			"protocol": "https",
			"mtls":     []interface{}{map[string]interface{}{}},
		})
		cfg := platformclientv2.NewConfiguration()

		diags := setupGateway(data, cfg)

		require.False(t, diags.HasError(), "%v", diags)
		requireClientCertificate(t, cfg, pems.clientCert, pems.clientKey)
	})

	t.Run("both environment variables for one item is an error", func(t *testing.T) {
		t.Setenv("GENESYSCLOUD_GATEWAY_MTLS_CERT_FILE", cert)
		t.Setenv("GENESYSCLOUD_GATEWAY_MTLS_CERT", string(pems.clientCert))
		data := gatewayProviderData(t, map[string]interface{}{
			"host":     "gw.local",
			"protocol": "https",
			"mtls": []interface{}{map[string]interface{}{
				"key_file": key,
				"ca_file":  ca,
			}},
		})

		diags := setupGateway(data, platformclientv2.NewConfiguration())

		require.True(t, diags.HasError())
		assert.Contains(t, diags[0].Summary, "GENESYSCLOUD_GATEWAY_MTLS_CERT_FILE")
	})
}

func TestUnitSetupGatewayErrors(t *testing.T) {
	pems := newTestMTLSPEMs(t)
	validMTLS := map[string]interface{}{
		"cert_content": string(pems.clientCert), "key_content": string(pems.clientKey), "ca_content": string(pems.ca),
	}
	header := []interface{}{map[string]interface{}{"name": "X-Gateway-Key", "value": "secret-key"}}
	tests := []struct {
		name    string
		gateway map[string]interface{}
		proxy   *platformclientv2.ProxyConfiguration
	}{
		{
			name:    "missing key",
			gateway: map[string]interface{}{"mtls": []interface{}{map[string]interface{}{"cert_content": string(pems.clientCert), "ca_content": string(pems.ca)}}},
		},
		{
			name: "file and content both set",
			gateway: map[string]interface{}{"mtls": []interface{}{map[string]interface{}{
				"cert_content": string(pems.clientCert), "cert_file": "/some/cert.pem",
				"key_content": string(pems.clientKey), "ca_content": string(pems.ca),
			}}},
		},
		{
			name: "unreadable file",
			gateway: map[string]interface{}{"mtls": []interface{}{map[string]interface{}{
				"cert_file":   filepath.Join(t.TempDir(), "missing.pem"),
				"key_content": string(pems.clientKey), "ca_content": string(pems.ca),
			}}},
		},
		{
			name: "key does not match certificate",
			gateway: map[string]interface{}{"mtls": []interface{}{map[string]interface{}{
				"cert_content": string(pems.clientCert), "key_content": string(pems.serverKey), "ca_content": string(pems.ca),
			}}},
		},
		{
			name: "invalid CA",
			gateway: map[string]interface{}{"mtls": []interface{}{map[string]interface{}{
				"cert_content": string(pems.clientCert), "key_content": string(pems.clientKey), "ca_content": "not a pem",
			}}},
		},
		{
			name:    "mtls over http",
			gateway: map[string]interface{}{"protocol": "http", "mtls": []interface{}{validMTLS}},
		},
		{
			name:    "headers without a host",
			gateway: map[string]interface{}{"host": "", "headers": header},
		},
		{
			name:    "mtls without a host",
			gateway: map[string]interface{}{"host": "", "mtls": []interface{}{validMTLS}},
		},
		{
			name:    "mtls through an https proxy block",
			gateway: map[string]interface{}{"mtls": []interface{}{validMTLS}},
			proxy:   &platformclientv2.ProxyConfiguration{Protocol: "https", Host: "proxy.local", Port: "443"},
		},
		{
			name: "header repeated in a different case",
			gateway: map[string]interface{}{"headers": []interface{}{
				map[string]interface{}{"name": "X-Api-Key", "value": "a"},
				map[string]interface{}{"name": "x-api-key", "value": "b"},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gateway := map[string]interface{}{"host": "gw.local", "protocol": "https"}
			for k, v := range tt.gateway {
				gateway[k] = v
			}
			cfg := platformclientv2.NewConfiguration()
			cfg.ProxyConfiguration = tt.proxy

			diags := setupGateway(gatewayProviderData(t, gateway), cfg)

			assert.True(t, diags.HasError())
			assert.Nil(t, gatewayAuthFor(cfg))
			assert.Nil(t, cfg.MTLSConfiguration)
		})
	}
}

func TestUnitGatewayAuthIsDeprecated(t *testing.T) {
	gateway := ProviderSchema()["gateway"].Elem.(*schema.Resource)
	assert.NotEmpty(t, gateway.Schema["auth"].Deprecated)
	assert.True(t, gateway.Schema["headers"].Elem.(*schema.Resource).Schema["value"].Sensitive)
	mtls := gateway.Schema["mtls"].Elem.(*schema.Resource)
	for _, attr := range []string{"cert_content", "key_content", "ca_content"} {
		assert.True(t, mtls.Schema[attr].Sensitive, attr)
	}
}
