package bootstrap

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/sshca"
	"github.com/wilminator/patchwright/internal/winaccess"
)

type rig struct {
	*Service
	mu      sync.Mutex // hooks run on several goroutines
	calls   []string
	logins  []*Login
	applied []int64
	failOn  map[int64]string // server id -> hook that fails
}

func newRig() *rig {
	r := &rig{failOn: map[int64]string{}}
	fam := map[int64]string{1: "linux", 2: "windows", 3: "", 4: "linux"}
	r.Service = &Service{
		GetServer: func(_ context.Context, id int64) (model.Server, error) {
			return model.Server{ID: id, OSFamily: fam[id]}, nil
		},
		GetCredential: func(_ context.Context, id int64) (model.Credential, error) {
			if id == 9 {
				return model.Credential{ID: 9, Name: "cert", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthCert}, nil
			}
			return model.Credential{ID: id, Name: "pw", AccountType: model.AccountLinuxLocal, SSHAuth: model.SSHAuthPassword}, nil
		},
		CAKeys: func(context.Context) (string, error) { return "ssh-ed25519 AAAA ca", nil },
		Linux: func(_ context.Context, id int64, o sshca.SetupOptions, l *Login) (string, error) {
			r.mu.Lock()
			r.calls = append(r.calls, "linux")
			r.logins = append(r.logins, l)
			r.mu.Unlock()
			if r.failOn[id] == "linux" {
				return "", errors.New("sudo: incorrect password")
			}
			return "", nil
		},
		Windows: func(_ context.Context, id int64, o winaccess.Options, l *Login) (winaccess.Report, error) {
			r.mu.Lock()
			r.calls = append(r.calls, "windows")
			r.mu.Unlock()
			if !o.OpenSSH || o.CAKeys == "" || o.Mode != winaccess.ModeConfigure {
				return winaccess.Report{}, errors.New("wrong options")
			}
			return winaccess.Report{}, nil
		},
		Verify: func(_ context.Context, id, cred int64) error {
			r.mu.Lock()
			r.calls = append(r.calls, "verify")
			r.mu.Unlock()
			if r.failOn[id] == "verify" {
				return errors.New("Permission denied")
			}
			return nil
		},
		Apply: func(_ context.Context, id, cred int64) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.applied = append(r.applied, id)
			return nil
		},
	}
	return r
}

func TestMixedFleetEndToEnd(t *testing.T) {
	r := newRig()
	res, err := r.Run(context.Background(), Input{ServerIDs: []int64{1, 2}, Login: &Login{Username: "svc", Password: "pw"},
		CredentialID: 9, Apply: true, Account: "svc"})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range res {
		if !x.OK || !x.Applied || len(x.Steps) != 3 {
			t.Errorf("server %d: %+v", x.ServerID, x)
		}
	}
	if len(r.applied) != 2 || r.logins[0] == nil || r.logins[0].Username != "svc" {
		t.Errorf("applied %v logins %v", r.applied, r.logins)
	}
}

func TestFailuresStopThatServerOnly(t *testing.T) {
	r := newRig()
	r.failOn[1] = "linux"
	r.failOn[4] = "verify"
	res, _ := r.Run(context.Background(), Input{ServerIDs: []int64{1, 3, 4, 2}, CredentialID: 9, Apply: true})
	byID := map[int64]Result{}
	for _, x := range res {
		byID[x.ServerID] = x
	}
	if byID[1].OK || len(byID[1].Steps) != 1 || !strings.Contains(byID[1].Steps[0].Detail, "incorrect password") {
		t.Errorf("setup failure: %+v", byID[1])
	}
	if byID[3].OK || !strings.Contains(byID[3].Steps[0].Detail, "scan the server first") {
		t.Errorf("unknown OS: %+v", byID[3])
	}
	if byID[4].OK || byID[4].Applied {
		t.Errorf("a server that cannot sign in with a certificate was switched: %+v", byID[4])
	}
	if !byID[2].OK || !byID[2].Applied {
		t.Errorf("the good server was held back: %+v", byID[2])
	}
	for _, id := range r.applied {
		if id == 1 || id == 4 || id == 3 {
			t.Errorf("server %d was switched", id)
		}
	}
}

func TestNoCredentialMeansNoCheckAndNoSwitch(t *testing.T) {
	r := newRig()
	res, _ := r.Run(context.Background(), Input{ServerIDs: []int64{1}})
	if !res[0].OK || res[0].Applied || len(r.applied) != 0 {
		t.Fatalf("%+v", res[0])
	}
	for _, c := range r.calls {
		if c == "verify" {
			t.Fatal("verified without a credential")
		}
	}
}

func TestValidation(t *testing.T) {
	r := newRig()
	bad := []Input{
		{},
		{ServerIDs: []int64{1}, Login: &Login{Username: "x"}},
		{ServerIDs: []int64{1}, Account: "a b"},
		{ServerIDs: []int64{1}, Apply: true},
		{ServerIDs: []int64{1}, CredentialID: 5}, // not an SSH certificate credential
	}
	for i, in := range bad {
		if _, err := r.Run(context.Background(), in); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}
