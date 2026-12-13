//go:build windows

package agent

import (
	"syscall"
	"time"

	"golang.org/x/sys/windows/registry"
)

func hostBootTime() time.Time {
	p := syscall.NewLazyDLL("kernel32.dll").NewProc("GetTickCount64")
	ms, _, _ := p.Call()
	if ms == 0 {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(ms) * time.Millisecond).Truncate(time.Second)
}

func hostRebootNeeded() *bool {
	needed := false
	for _, k := range []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
	} {
		if h, err := registry.OpenKey(registry.LOCAL_MACHINE, k, registry.QUERY_VALUE); err == nil {
			h.Close()
			needed = true
		}
	}
	if h, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager`, registry.QUERY_VALUE); err == nil {
		if v, _, err := h.GetStringsValue("PendingFileRenameOperations"); err == nil && len(v) > 0 {
			needed = true
		}
		h.Close()
	}
	return &needed
}
