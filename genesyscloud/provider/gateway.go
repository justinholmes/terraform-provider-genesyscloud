package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/mypurecloud/platform-client-sdk-go/v204/platformclientv2"
)

const (
	gatewayPathNameAPI   = "api"
	gatewayPathNameLogin = "login"

	// sdkHTTPTimeout matches the timeout of the SDK's DefaultHttpClient
	sdkHTTPTimeout = 16 * time.Second
)

// gatewayEnabled reports whether cfg routes Genesys Cloud requests through a gateway, the same check the SDK makes.
func gatewayEnabled(cfg *platformclientv2.Configuration) bool {
	return cfg != nil && cfg.GateWayConfiguration != nil && cfg.GateWayConfiguration.Host != ""
}

// gatewayURL builds a gateway URL the same way the SDK's (unexported) getConfUrl does: the path value configured for
// pathName ("api" or "login") is inserted between the gateway host and extendedPath. Ports 80 and 443 are left out.
func gatewayURL(gw *platformclientv2.GateWayConfiguration, pathName, extendedPath string) (*url.URL, error) {
	pathValue := ""
	for _, param := range gw.PathParams {
		if param == nil || param.PathName != pathName {
			continue
		}
		if value := strings.Trim(strings.TrimSpace(param.PathValue), "/"); value != "" {
			pathValue = "/" + value
		}
		break
	}

	host := gw.Host
	if gw.Port != "" && gw.Port != "80" && gw.Port != "443" {
		host += ":" + gw.Port
	}
	return url.Parse(fmt.Sprintf("%s://%s%s%s", gw.Protocol, host, pathValue, extendedPath))
}

// gatewayAuth holds the credentials presented to the gateway: custom headers and the mTLS client certificate.
// They are kept out of the SDK configuration (DefaultHeader, MTLSConfiguration) on purpose: the SDK logs default
// headers unredacted, and its own mTLS support turns off server certificate verification.
type gatewayAuth struct {
	// origin is the gateway the credentials were configured for. It is fixed when the credentials are created, so
	// they are never sent to a different gateway if the SDK configuration later changes.
	origin gatewayOrigin
	// headers are keyed by canonical header name
	headers map[string]string
	// transport is used for requests to the gateway: proxy-aware, with the verified mTLS client configuration if any
	transport *http.Transport
}

func newGatewayAuth(cfg *platformclientv2.Configuration, headers map[string]string, tlsConfig *tls.Config) (*gatewayAuth, error) {
	origin, err := gatewayOriginOf(cfg.GateWayConfiguration)
	if err != nil {
		return nil, err
	}
	tr := newProxyAwareTransport(cfg)
	if tlsConfig != nil {
		tr.TLSClientConfig = tlsConfig
		tr.Proxy = refuseHTTPSProxy(tr.Proxy)
	}
	return &gatewayAuth{origin: origin, headers: headers, transport: tr}, nil
}

// errMTLSThroughHTTPSProxy is returned for gateway requests when mTLS is configured and the selected proxy uses
// https: net/http would use the same TLS configuration for the proxy handshake and offer it the client certificate.
var errMTLSThroughHTTPSProxy = errors.New("gateway mtls cannot be used through an https proxy, because the client certificate could be offered to the proxy: use an http proxy")

// refuseHTTPSProxy wraps a proxy selector so that it fails for https proxies (see errMTLSThroughHTTPSProxy).
func refuseHTTPSProxy(proxy func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		if proxy == nil {
			return nil, nil
		}
		u, err := proxy(req)
		if err == nil && u != nil && strings.EqualFold(u.Scheme, "https") {
			return nil, errMTLSThroughHTTPSProxy
		}
		return u, err
	}
}

// gatewayOrigin is the scheme, host and port of a gateway, normalised for comparison: lower case, IPv6 hosts without
// brackets, and the default port filled in.
type gatewayOrigin struct {
	scheme, host, port string
}

func gatewayOriginOf(gw *platformclientv2.GateWayConfiguration) (gatewayOrigin, error) {
	if gw == nil || gw.Host == "" {
		return gatewayOrigin{}, errors.New("no gateway host is configured")
	}
	u, err := gatewayURL(gw, "", "")
	if err != nil {
		return gatewayOrigin{}, fmt.Errorf("invalid gateway address: %w", err)
	}
	return originOf(u), nil
}

func originOf(u *url.URL) gatewayOrigin {
	scheme := strings.ToLower(u.Scheme)
	return gatewayOrigin{scheme: scheme, host: strings.ToLower(u.Hostname()), port: effectivePort(scheme, u.Port())}
}

func (o gatewayOrigin) matches(u *url.URL) bool {
	return o.host != "" && originOf(u) == o
}

// gatewayAuthFor returns the gateway credentials installed on cfg by setupGateway, or nil.
func gatewayAuthFor(cfg *platformclientv2.Configuration) *gatewayAuth {
	if cfg == nil {
		return nil
	}
	if client, ok := cfg.APIClient.GetHttpClient().(*gatewayHTTPClient); ok {
		return client.auth
	}
	return nil
}

// gatewayRoundTripper adds the gateway credentials to requests for the gateway origin and sends them over the gateway
// transport; any other request goes out through direct, so gateway credentials never reach third parties, including
// on redirects. With rewrite set (requests made outside the SDK), requests for the Genesys Cloud API and login hosts
// are first sent to the gateway the way the SDK sends its own.
type gatewayRoundTripper struct {
	cfg     *platformclientv2.Configuration
	auth    *gatewayAuth // nil when no gateway credentials are configured
	direct  http.RoundTripper
	rewrite bool
}

func (rt *gatewayRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req
	if rt.rewrite {
		if pathName, ok := genesysPathName(rt.cfg, req.URL); ok {
			rewritten, err := rt.toGateway(req, pathName)
			if err != nil {
				closeRequestBody(req)
				return nil, err
			}
			out = rewritten
		}
	}

	if rt.auth == nil || !rt.auth.origin.matches(out.URL) {
		if out != req {
			// Rewritten to the gateway, but there are no gateway credentials to add
			return rt.direct.RoundTrip(out)
		}
		return rt.direct.RoundTrip(req)
	}

	if out == req {
		// A RoundTripper must not modify the caller's request
		out = req.Clone(req.Context())
	}
	for name, value := range rt.auth.headers {
		if out.Header.Get(name) == "" {
			out.Header.Set(name, value)
		}
	}
	return rt.auth.transport.RoundTrip(out)
}

// toGateway returns a copy of req sent to the gateway, with the configuration's default headers (e.g. User-Agent)
// added where the request does not set them, matching the SDK's precedence.
func (rt *gatewayRoundTripper) toGateway(req *http.Request, pathName string) (*http.Request, error) {
	extendedPath := req.URL.EscapedPath()
	if pathName == gatewayPathNameAPI {
		// Like the SDK, keep only the part of the path from /api/v2 onward
		if index := strings.Index(extendedPath, "/api/v2"); index != -1 {
			extendedPath = extendedPath[index:]
		}
	}
	target, err := gatewayURL(rt.cfg.GateWayConfiguration, pathName, extendedPath)
	if err != nil {
		return nil, fmt.Errorf("failed to build gateway URL: %w", err)
	}
	target.RawQuery = req.URL.RawQuery

	out := req.Clone(req.Context())
	out.URL = target
	out.Host = ""
	for name, value := range rt.cfg.DefaultHeader {
		if out.Header.Get(name) == "" {
			out.Header.Set(name, value)
		}
	}
	return out, nil
}

// checkRedirect fixes up redirects of requests that were rewritten to the gateway. net/http only knows the original
// (Genesys Cloud) URL, so it resolves a relative Location against it, which would be rewritten to the gateway a second
// time, and it drops Authorization on a redirect to the gateway's host. Relative locations are resolved against the
// URL actually sent, and Authorization is kept within the gateway. Other redirects follow the default rules.
func (rt *gatewayRoundTripper) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}

	if resp := req.Response; resp != nil && resp.Request != nil && resp.Request.URL != nil {
		sent, asked := resp.Request.URL, via[len(via)-1].URL
		location, err := url.Parse(resp.Header.Get("Location"))
		if err == nil && location.Scheme == "" && location.Host == "" && !strings.EqualFold(sent.Host, asked.Host) {
			req.URL = sent.ResolveReference(location)
			req.Host = ""
		}
	}

	first := via[0]
	if _, fromGenesys := genesysPathName(rt.cfg, first.URL); fromGenesys && isGatewayOrigin(rt.cfg.GateWayConfiguration, req.URL) {
		if auth := first.Header.Get("Authorization"); auth != "" && req.Header.Get("Authorization") == "" {
			req.Header.Set("Authorization", auth)
		}
	}
	return nil
}

// genesysPathName returns the gateway path name ("api" or "login") for a URL on the Genesys Cloud API or login host
// of the configuration's region, and false for any other host.
func genesysPathName(cfg *platformclientv2.Configuration, u *url.URL) (string, bool) {
	base, err := url.Parse(cfg.BasePath)
	if err != nil || base.Hostname() == "" {
		return "", false
	}
	apiHost := strings.ToLower(base.Hostname())
	host := strings.ToLower(u.Hostname())

	if host == apiHost {
		return gatewayPathNameAPI, true
	}
	if region, found := strings.CutPrefix(apiHost, "api."); found && host == "login."+region {
		return gatewayPathNameLogin, true
	}
	return "", false
}

// isGatewayOrigin reports whether u has the configured gateway's scheme, host and port.
func isGatewayOrigin(gw *platformclientv2.GateWayConfiguration, u *url.URL) bool {
	origin, err := gatewayOriginOf(gw)
	return err == nil && origin.matches(u)
}

func effectivePort(scheme, port string) string {
	if port != "" {
		return port
	}
	switch strings.ToLower(scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// mtlsTLSConfig builds the client TLS configuration for mTLS to the gateway. Unlike the SDK it keeps server
// certificate verification on: the gateway certificate must chain to the system roots or to the configured CA.
func mtlsTLSConfig(certPEM, keyPEM, caPEM []byte) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid gateway mTLS client certificate or key: %w", err)
	}

	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid gateway mTLS CA certificate: no PEM certificates found")
	}

	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      roots,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

func closeRequestBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}

// gatewayHTTPClient replaces the SDK's DefaultHttpClient when gateway credentials are configured, so SDK login and
// API calls present them through gatewayRoundTripper. It behaves like DefaultHttpClient (retryablehttp, 16s timeout)
// except that it owns its transport: the SDK's SetTransport is ignored because the SDK builds per-call transports that
// drop environment proxy settings and, for mTLS, disable server certificate verification. The proxy block, or
// HTTP(S)_PROXY/NO_PROXY without one, is applied through ProxyFunc instead.
type gatewayHTTPClient struct {
	client *retryablehttp.Client
	auth   *gatewayAuth
}

var _ platformclientv2.AbstractHttpClient = (*gatewayHTTPClient)(nil)

type noopRetryableLogger struct{}

func (noopRetryableLogger) Printf(string, ...interface{}) {}

func newGatewayHTTPClient(cfg *platformclientv2.Configuration, auth *gatewayAuth) *gatewayHTTPClient {
	rt := &gatewayRoundTripper{cfg: cfg, auth: auth, direct: transport(cfg)}
	client := retryablehttp.NewClient()
	client.Logger = noopRetryableLogger{}
	client.HTTPClient.Timeout = sdkHTTPTimeout
	client.HTTPClient.Transport = rt
	return &gatewayHTTPClient{client: client, auth: auth}
}

func (c *gatewayHTTPClient) Do(options *platformclientv2.HTTPRequestOptions) (*http.Response, error) {
	request, err := options.ToRetryableRequest()
	if err != nil {
		return nil, err
	}
	return c.client.Do(request)
}

func (c *gatewayHTTPClient) SetRetryMax(max int) { c.client.RetryMax = max }

func (c *gatewayHTTPClient) SetRetryWaitMax(duration time.Duration) { c.client.RetryWaitMax = duration }

func (c *gatewayHTTPClient) SetRetryWaitMin(duration time.Duration) { c.client.RetryWaitMin = duration }

func (c *gatewayHTTPClient) SetPreHook(hook func(retryablehttp.Logger, *http.Request, int)) {
	c.client.RequestLogHook = hook
}

func (c *gatewayHTTPClient) SetPostHook(hook func(retryablehttp.Logger, *http.Response)) {
	c.client.ResponseLogHook = hook
}

func (c *gatewayHTTPClient) SetCheckRetry(checkRetry func(ctx context.Context, resp *http.Response, err error) (bool, error)) {
	c.client.CheckRetry = checkRetry
}

// SetTransport is ignored: see gatewayHTTPClient.
func (c *gatewayHTTPClient) SetTransport(*http.Transport) {}

// SetHttpsAgent is ignored: the provider configures proxies through the proxy block, not the SDK's ProxyAgent.
func (c *gatewayHTTPClient) SetHttpsAgent(*platformclientv2.ProxyAgent) {}

// close drops idle gateway connections when a configuration is discarded. The credentials are not cleared because a
// configuration made with CopyGatewaySettings may still share them; they are released with the last reference.
func (c *gatewayHTTPClient) close() {
	if c.auth != nil && c.auth.transport != nil {
		c.auth.transport.CloseIdleConnections()
	}
}

// CopyGatewaySettings gives dst the proxy and gateway settings of src, including the gateway credentials, so that a
// fresh configuration built from src sends requests the same way. dst gets its own SDK HTTP client.
func CopyGatewaySettings(src, dst *platformclientv2.Configuration) {
	dst.ProxyConfiguration = src.ProxyConfiguration
	dst.GateWayConfiguration = src.GateWayConfiguration
	if auth := gatewayAuthFor(src); auth != nil {
		_ = dst.APIClient.SetHttpClient(newGatewayHTTPClient(dst, auth))
	}
}
