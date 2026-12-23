package server

import (
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

func TestCertServerKeepsAnSSHPortOnlyWhenSSHWasFirst(t *testing.T) {
	win := certServer(model.Server{Port: 5985, Transports: []string{"winrm", "rpc"}}, 7)
	if win.Port != 0 || len(win.Transports) != 1 || win.Transports[0] != "ssh" || *win.CredentialID != 7 {
		t.Fatalf("winrm server: %+v", win)
	}
	lin := certServer(model.Server{Port: 2222, Transports: []string{"ssh", "agent"}}, 7)
	if lin.Port != 2222 || len(lin.Transports) != 1 {
		t.Fatalf("ssh server on a custom port: %+v", lin)
	}
}
