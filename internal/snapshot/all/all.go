// Package all registers every snapshot provider kind. The server binary
// imports it for side effects:
//
//	import _ "github.com/wilminator/patchwright/internal/snapshot/all"
//
// Providers register from init() so the core snapshot package never
// imports vendor SDKs; this package is the one place that pulls them all in.
package all

import (
	_ "github.com/wilminator/patchwright/internal/snapshot/aws"
	_ "github.com/wilminator/patchwright/internal/snapshot/azure"
	_ "github.com/wilminator/patchwright/internal/snapshot/hyperv"
	_ "github.com/wilminator/patchwright/internal/snapshot/kvm"
	_ "github.com/wilminator/patchwright/internal/snapshot/nutanix"
	_ "github.com/wilminator/patchwright/internal/snapshot/ossnap"
	_ "github.com/wilminator/patchwright/internal/snapshot/truenas"
	_ "github.com/wilminator/patchwright/internal/snapshot/vmware"
)
