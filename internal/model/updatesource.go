package model

import (
	"fmt"
	"strings"
)

// UpdateSource says where the Windows Update Agent on a Windows server
// should look for updates. It is set per server and per group; see
// docs/windows-update-source.md and decisions.md #2.
type UpdateSource string

const (
	// UpdateSourceInherit means "no opinion here": a server takes its
	// groups' setting, and a group defers to the device. It is the
	// default for every server and group.
	UpdateSourceInherit UpdateSource = "inherit"
	// UpdateSourceDevice uses whatever the device is configured for: WSUS
	// when a WSUS policy is set, otherwise Windows Update or Microsoft
	// Update as registered on the machine. Patchwright changes nothing.
	UpdateSourceDevice UpdateSource = "device"
	// UpdateSourceMicrosoftUpdate bypasses WSUS and asks Microsoft Update
	// directly: Windows plus other Microsoft products (SQL Server, Office,
	// .NET, ...). The Microsoft Update service is registered on the server
	// if needed, without making it the default for Automatic Updates.
	UpdateSourceMicrosoftUpdate UpdateSource = "microsoft_update"
	// UpdateSourceWindowsUpdate bypasses WSUS and asks Windows Update
	// directly: Windows only. Useful where registering the Microsoft
	// Update service is not allowed.
	UpdateSourceWindowsUpdate UpdateSource = "windows_update"
)

// UpdateSources lists every valid value, inherit first.
var UpdateSources = []UpdateSource{
	UpdateSourceInherit, UpdateSourceDevice, UpdateSourceMicrosoftUpdate, UpdateSourceWindowsUpdate,
}

// Valid reports whether s is one of UpdateSources.
func (s UpdateSource) Valid() bool {
	for _, v := range UpdateSources {
		if s == v {
			return true
		}
	}
	return false
}

// BypassesWSUS reports whether s talks to Microsoft directly even when
// the device has a WSUS policy.
func (s UpdateSource) BypassesWSUS() bool {
	return s == UpdateSourceMicrosoftUpdate || s == UpdateSourceWindowsUpdate
}

// GroupUpdateSource is one group's setting, as seen when resolving a
// server's effective source.
type GroupUpdateSource struct {
	GroupID   int64        `json:"group_id"`
	GroupName string       `json:"group_name"`
	Source    UpdateSource `json:"source"`
}

// ResolveUpdateSource works out the source a job should use:
//
//  1. A server setting other than inherit wins.
//  2. Otherwise the groups decide. Groups set to inherit are ignored; if
//     the rest agree, that value is used.
//  3. If they disagree, or none has an opinion, the device decides.
//
// Disagreeing groups fall back to the device on purpose: bypassing WSUS is
// a deliberate choice, so it should never happen because of which group
// happened to be read first. The reason string says which rule applied.
func ResolveUpdateSource(server UpdateSource, groups []GroupUpdateSource) (UpdateSource, string) {
	if server != "" && server != UpdateSourceInherit {
		return server, "set on the server"
	}
	var (
		picked UpdateSource
		from   []string
		clash  bool
	)
	for _, g := range groups {
		if g.Source == "" || g.Source == UpdateSourceInherit {
			continue
		}
		if picked == "" {
			picked = g.Source
		} else if g.Source != picked {
			clash = true
		}
		from = append(from, fmt.Sprintf("%s: %s", g.GroupName, g.Source))
	}
	switch {
	case clash:
		return UpdateSourceDevice, fmt.Sprintf("groups disagree (%s), so the device configuration is used", strings.Join(from, ", "))
	case picked != "":
		return picked, "from group " + strings.Join(from, ", ")
	}
	return UpdateSourceDevice, "default: the device's own configuration"
}
