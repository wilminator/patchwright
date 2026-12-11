package server

import (
	"github.com/wilminator/patchwright/internal/snapshot/kvm"
)

// kvmConnector gives a KVM snapshot provider with host_server_id the same
// way into the libvirt host that Hyper-V providers get into theirs: that
// managed server's own transport list and credential (including the agent
// tunnel), so no second copy of an SSH key is stored for the hypervisor.
func kvmConnector(c *connector) kvm.Connector {
	return kvm.Connector(hypervConnector(c))
}
