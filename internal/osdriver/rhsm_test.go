package osdriver

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/wilminator/patchwright/internal/transport"
	"github.com/wilminator/patchwright/internal/transport/fake"
)

type rhsmCase struct {
	name      string
	noSM      bool   // subscription-manager absent
	identity  string // fixture; "" = registered
	unreg     bool
	status    string // fixture
	repolist  string // fixture
	repoExit  int
	hostname  string
	wantCause string
	wantNote  string
}

func TestCheckRHELSubscription(t *testing.T) {
	cases := []rhsmCase{
		{name: "current", status: "current", repolist: "dnf-repolist", wantNote: "subscription current"},
		{name: "simple content access", status: "sca", repolist: "dnf-repolist", wantNote: "simple content access"},
		{name: "simple content access, newer wording", status: "registered", repolist: "dnf-repolist", wantNote: "simple content access"},
		{name: "insufficient still passes", status: "insufficient", repolist: "dnf-repolist", wantNote: "Insufficient"},
		{name: "satellite", status: "current", repolist: "dnf-repolist", hostname: "hostname = satellite.example.com\n", wantNote: "satellite.example.com"},
		{name: "red hat cdn is not noted", status: "current", repolist: "dnf-repolist", hostname: "hostname = subscription.rhsm.redhat.com\n", wantNote: "subscription current"},
		{name: "expired", status: "invalid", repolist: "dnf-repolist", wantCause: SubInvalid},
		{name: "unknown status", status: "unknown", repolist: "dnf-repolist", wantCause: SubUnknown},
		{name: "unregistered", unreg: true, repolist: "dnf-repolist-unregistered", wantCause: SubNotRegistered},
		{name: "unregistered with custom repos", unreg: true, repolist: "dnf-repolist-custom", wantNote: "1 custom repositories"},
		{name: "cdn unreachable", status: "current", repolist: "dnf-repolist-unreachable", repoExit: 1, wantCause: SubReposUnreachable},
		{name: "registered but no repos", status: "current", repolist: "dnf-repolist-unregistered", wantCause: SubNoRepos},
		{name: "no subscription-manager, custom repos", noSM: true, repolist: "dnf-repolist-custom", wantNote: "not installed"},
		{name: "no subscription-manager, no repos", noSM: true, repolist: "dnf-repolist-unregistered", wantCause: SubNoRepos},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ft := fake.New(transport.SSH)
			smExit := 0
			if c.noSM {
				smExit = 1
			}
			ft.On("command -v subscription-manager", fake.Response{ExitCode: smExit})
			ft.On("rhsm.conf", fake.Response{Stdout: c.hostname})
			if c.unreg {
				ft.On("subscription-manager identity", fake.Response{ExitCode: 1, Stdout: linuxFixture(t, "rhel-9.4.rhsm-identity-unregistered")})
			} else {
				ft.On("subscription-manager identity", fake.Response{Stdout: linuxFixture(t, "rhel-9.4.rhsm-identity")})
				if c.status != "" {
					code := 1
					if c.status == "current" || c.status == "sca" || c.status == "registered" {
						code = 0
					}
					ft.On("subscription-manager status", fake.Response{ExitCode: code, Stdout: linuxFixture(t, "rhel-9.4.rhsm-status-"+c.status)})
				}
			}
			ft.On("repolist", fake.Response{ExitCode: c.repoExit, Stdout: linuxFixture(t, "rhel-9.4."+c.repolist)})

			note, err := CheckRHELSubscription(context.Background(), ft)
			if c.wantCause != "" {
				var se *SubscriptionError
				if !errors.As(err, &se) || se.Cause != c.wantCause {
					t.Fatalf("err = %v, want cause %s", err, c.wantCause)
				}
				if se.Detail == "" {
					t.Error("empty detail")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(note, c.wantNote) {
				t.Errorf("note = %q, want it to contain %q", note, c.wantNote)
			}
			if c.noSM {
				for _, cmd := range ft.Commands {
					if strings.Contains(cmd.Script, "subscription-manager status") {
						t.Error("ran status without subscription-manager")
					}
				}
			}
		})
	}
}

func TestRHELSubscriptionOnlyForRHEL(t *testing.T) {
	for id, want := range map[string]bool{"rhel": true, "rocky": false, "almalinux": false, "ol": false, "centos": false, "fedora": false} {
		if got := NeedsSubscriptionCheck(OSInfo{Family: "linux", ID: id}); got != want {
			t.Errorf("%s = %v", id, got)
		}
	}
	if NeedsSubscriptionCheck(OSInfo{Family: "windows", ID: "rhel"}) {
		t.Error("windows")
	}
}
