package provider

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/mypurecloud/platform-client-sdk-go/v204/platformclientv2"
)

// setupGateway copies the provider `gateway` block into the SDK configuration: the gateway address and path params,
// and the gateway credentials (custom headers and the mTLS client certificate), which are installed as the SDK's HTTP
// client so they are only sent to the gateway.
func setupGateway(data *schema.ResourceData, config *platformclientv2.Configuration) diag.Diagnostics {
	gatewaySet, ok := data.Get("gateway").(*schema.Set)
	if !ok {
		return nil
	}
	// The credentials of the block whose settings end up in GateWayConfiguration. Credentials from any other block
	// must not survive, or they would be sent to that block's gateway.
	var auth *gatewayAuth
	for _, gatewayObj := range gatewaySet.List() {
		auth = nil
		gateway, ok := gatewayObj.(map[string]interface{})
		if !ok {
			continue
		}

		config.GateWayConfiguration = &platformclientv2.GateWayConfiguration{
			Host:     gateway["host"].(string),
			Port:     gateway["port"].(string),
			Protocol: gateway["protocol"].(string),
		}

		if paramSet, ok := gateway["path_params"].(*schema.Set); ok {
			for _, paramElement := range paramSet.List() {
				param := paramElement.(map[string]interface{})
				config.GateWayConfiguration.PathParams = append(config.GateWayConfiguration.PathParams, &platformclientv2.PathParams{
					PathName:  param["path_name"].(string),
					PathValue: param["path_value"].(string),
				})
			}
		}

		// Deprecated: the SDK does not use these, but keep copying them so existing configurations behave the same
		if authSet, ok := gateway["auth"].(*schema.Set); ok {
			for _, authElement := range authSet.List() {
				auth := authElement.(map[string]interface{})
				config.GateWayConfiguration.Auth = &platformclientv2.Auth{
					UserName: auth["username"].(string),
					Password: auth["password"].(string),
				}
			}
		}

		headers, err := gatewayHeaders(gateway)
		if err != nil {
			return diag.Errorf("invalid gateway headers: %v", err)
		}

		var tlsConfig *tls.Config
		if mtlsList, ok := gateway["mtls"].([]interface{}); ok && len(mtlsList) > 0 {
			mtls, ok := mtlsList[0].(map[string]interface{})
			if !ok {
				mtls = map[string]interface{}{}
			}
			if !strings.EqualFold(config.GateWayConfiguration.Protocol, "https") {
				return diag.Errorf("invalid gateway mtls configuration: the gateway protocol must be https, got %q", config.GateWayConfiguration.Protocol)
			}
			if config.ProxyConfiguration != nil && strings.EqualFold(config.ProxyConfiguration.Protocol, "https") {
				return diag.Errorf("invalid gateway mtls configuration: %v", errMTLSThroughHTTPSProxy)
			}
			tlsConfig, err = buildGatewayTLSConfig(mtls)
			if err != nil {
				return diag.Errorf("invalid gateway mtls configuration: %v", err)
			}
		}

		if len(headers) == 0 && tlsConfig == nil {
			continue
		}
		if config.GateWayConfiguration.Host == "" {
			return diag.Errorf("gateway headers and mtls need a gateway host: set host or the GENESYSCLOUD_GATEWAY_HOST environment variable")
		}

		for name := range headers {
			registerSensitiveHeader(name)
		}
		if auth, err = newGatewayAuth(config, headers, tlsConfig); err != nil {
			return diag.Errorf("invalid gateway configuration: %v", err)
		}
	}

	// Gateway credentials go to an SDK HTTP client that adds them only to requests for the gateway, instead of
	// DefaultHeader/MTLSConfiguration: see gatewayAuth. Without credentials, drop a client left from an earlier
	// configuration of this SDK configuration (e.g. the shared default one).
	if auth != nil {
		if err := config.APIClient.SetHttpClient(newGatewayHTTPClient(config, auth)); err != nil {
			return diag.Errorf("failed to configure the gateway HTTP client: %v", err)
		}
	} else if previous, ok := config.APIClient.GetHttpClient().(*gatewayHTTPClient); ok {
		previous.close()
		if err := config.APIClient.SetHttpClient(platformclientv2.NewDefaultHttpClient(nil)); err != nil {
			return diag.Errorf("failed to reset the SDK HTTP client: %v", err)
		}
	}
	return nil
}

// gatewayHeaders returns the configured gateway headers keyed by canonical name, rejecting names repeated in a
// different case, which would otherwise be sent inconsistently.
func gatewayHeaders(gateway map[string]interface{}) (map[string]string, error) {
	list, _ := gateway["headers"].([]interface{})
	headers := make(map[string]string, len(list))
	for _, element := range list {
		header, ok := element.(map[string]interface{})
		if !ok {
			continue
		}
		name := http.CanonicalHeaderKey(header["name"].(string))
		if _, exists := headers[name]; exists {
			return nil, fmt.Errorf("header %q is set more than once", name)
		}
		headers[name] = header["value"].(string)
	}
	return headers, nil
}

// buildGatewayTLSConfig resolves the certificate, key and CA, each from either a file or PEM content, and checks that
// they parse so a misconfiguration fails when the provider is configured rather than on the first call.
func buildGatewayTLSConfig(mtls map[string]interface{}) (*tls.Config, error) {
	cert, err := resolveGatewayPEM(mtls, "cert")
	if err != nil {
		return nil, err
	}
	key, err := resolveGatewayPEM(mtls, "key")
	if err != nil {
		return nil, err
	}
	ca, err := resolveGatewayPEM(mtls, "ca")
	if err != nil {
		return nil, err
	}
	return mtlsTLSConfig(cert, key, ca)
}

// gatewayMTLSEnvVar returns the environment variable for an mtls attribute, e.g. GENESYSCLOUD_GATEWAY_MTLS_CERT_FILE
// for cert_file and GENESYSCLOUD_GATEWAY_MTLS_CERT for cert_content.
func gatewayMTLSEnvVar(attr string) string {
	return "GENESYSCLOUD_GATEWAY_MTLS_" + strings.ToUpper(strings.TrimSuffix(attr, "_content"))
}

// resolveGatewayPEM returns the PEM bytes for one mtls item ("cert", "key" or "ca") from its <item>_file or
// <item>_content attribute; exactly one of the two may be set. The environment variables are only a fallback for
// when neither is set in the configuration, so an explicit setting is never in conflict with the environment.
func resolveGatewayPEM(mtls map[string]interface{}, item string) ([]byte, error) {
	fileAttr, contentAttr := item+"_file", item+"_content"
	path, _ := mtls[fileAttr].(string)
	content, _ := mtls[contentAttr].(string)
	source := "configuration"

	if path == "" && content == "" {
		path = os.Getenv(gatewayMTLSEnvVar(fileAttr))
		content = os.Getenv(gatewayMTLSEnvVar(contentAttr))
		fileAttr, contentAttr = gatewayMTLSEnvVar(fileAttr), gatewayMTLSEnvVar(contentAttr)
		source = "environment"
	}

	switch {
	case path != "" && content != "":
		return nil, fmt.Errorf("only one of %s and %s can be set in the %s", fileAttr, contentAttr, source)
	case content != "":
		return []byte(content), nil
	case path != "":
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read %s: %w", fileAttr, err)
		}
		return pem, nil
	default:
		return nil, fmt.Errorf("one of %s_file or %s_content is required", item, item)
	}
}

// validateGatewayHeaderName checks that a custom gateway header has a valid HTTP header name (RFC 9110 token) and is
// not Authorization: the SDK sets Authorization on every request, which would replace a gateway value.
func validateGatewayHeaderName(i interface{}, k string) ([]string, []error) {
	name, ok := i.(string)
	if !ok {
		return nil, []error{fmt.Errorf("expected %s to be a string", k)}
	}
	if name == "" {
		return nil, []error{fmt.Errorf("%s must not be empty", k)}
	}
	for _, r := range name {
		if !isHeaderTokenChar(r) {
			return nil, []error{fmt.Errorf("%s %q is not a valid HTTP header name", k, name)}
		}
	}
	if strings.EqualFold(name, "Authorization") {
		return nil, []error{fmt.Errorf("%s cannot be Authorization: the provider sets it on every request for Genesys Cloud credentials, so use a different header for the gateway", k)}
	}
	if strings.EqualFold(name, "Host") {
		return nil, []error{fmt.Errorf("%s cannot be Host: it is taken from the gateway address", k)}
	}
	return nil, nil
}

func isHeaderTokenChar(r rune) bool {
	if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
		return true
	}
	return strings.ContainsRune("!#$%&'*+-.^_`|~", r)
}

var (
	sensitiveHeadersMu sync.RWMutex
	// sensitiveHeaders holds the canonical names of headers, besides Authorization, whose values must not be logged
	sensitiveHeaders = map[string]struct{}{}
)

func registerSensitiveHeader(name string) {
	sensitiveHeadersMu.Lock()
	defer sensitiveHeadersMu.Unlock()
	sensitiveHeaders[http.CanonicalHeaderKey(name)] = struct{}{}
}

// isSensitiveHeader reports whether a header value must be redacted from logs: Authorization and gateway headers.
func isSensitiveHeader(name string) bool {
	if strings.EqualFold(name, "Authorization") {
		return true
	}
	sensitiveHeadersMu.RLock()
	defer sensitiveHeadersMu.RUnlock()
	_, ok := sensitiveHeaders[http.CanonicalHeaderKey(name)]
	return ok
}
