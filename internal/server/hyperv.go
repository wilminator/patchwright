package server

import (
	"context"

	"github.com/wilminator/patchwright/internal/snapshot/hyperv"
	"github.com/wilminator/patchwright/internal/transport"
)

// hypervConnector adapts connector (open a transport to a managed server,
// decrypting its credential just for this call) to hyperv.Connector. A
// Hyper-V snapshot provider with host_server_id uses it to run its
// PowerShell on the Hyper-V host through that server's own transport list,
// so the agent tunnel works and no second copy of the credential is stored.
func hypervConnector(c *connector) hyperv.Connector {
	return func(ctx context.Context, serverID int64) (transport.Transport, error) {
		t, _, err := c.Connect(ctx, serverID)
		return t, err
	}
}
