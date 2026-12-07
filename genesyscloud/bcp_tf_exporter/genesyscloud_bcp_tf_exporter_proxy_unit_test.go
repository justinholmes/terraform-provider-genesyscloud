package bcp_tf_exporter

import (
	"testing"

	"github.com/mypurecloud/platform-client-sdk-go/v204/platformclientv2"
	"github.com/stretchr/testify/assert"
)

func TestUnitNewDependencyLookupConfigKeepsProxyAndGateway(t *testing.T) {
	src := platformclientv2.NewConfiguration()
	src.BasePath = "https://api.mypurecloud.com"
	src.AccessToken = "token"
	src.DefaultHeader = map[string]string{"X-Gateway-Key": "secret"}
	src.ProxyConfiguration = &platformclientv2.ProxyConfiguration{Host: "proxy.local"}
	src.GateWayConfiguration = &platformclientv2.GateWayConfiguration{Host: "gw.local"}

	got := newDependencyLookupConfig(src)

	assert.NotSame(t, src, got)
	assert.Equal(t, src.BasePath, got.BasePath)
	assert.Equal(t, src.AccessToken, got.AccessToken)
	assert.Equal(t, src.DefaultHeader, got.DefaultHeader)
	assert.Same(t, src.ProxyConfiguration, got.ProxyConfiguration)
	assert.Same(t, src.GateWayConfiguration, got.GateWayConfiguration)
}
