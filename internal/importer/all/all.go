// Package all registers every import source kind. The server binary
// imports it for its side effects:
//
//	import _ "github.com/wilminator/patchwright/internal/importer/all"
package all

import (
	_ "github.com/wilminator/patchwright/internal/importer/ad"    // Active Directory
	_ "github.com/wilminator/patchwright/internal/importer/cloud" // AWS, Azure, VMware, Nutanix, Hyper-V, KVM, TrueNAS
)
