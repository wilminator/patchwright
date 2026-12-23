package credrotate

import (
	"fmt"
	"time"
)

// Account is what a domain controller says about the account.
type Account struct {
	DN                 string
	Disabled           bool
	CannotChange       bool
	CannotChangeKnown  bool      // false when the security descriptor could not be read
	MustChange         bool      // pwdLastSet is 0: "must change password at next logon"
	PwdLastSet         time.Time // zero when MustChange
	PasswordNeverExp   bool
	LockedOut          bool
	HasPolicyDetails   bool
	MinAge             time.Duration
	MinLength          int
	HistoryLength      int
	ComplexityRequired bool
	PolicyFromPSO      bool
}

// Finding is one thing the preflight check noticed.
type Finding struct {
	Level   string `json:"level"` // blocker | warning | info
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Preflight is the result of checking an account before changing it.
type Preflight struct {
	Findings []Finding `json:"findings"`
	// RetryAt is the earliest time a blocker that waits (minimum password
	// age) clears. Nil when blockers need a person, or when there are none.
	RetryAt *time.Time `json:"retry_at,omitempty"`
}

// Blocked reports whether any finding stops the change.
func (p Preflight) Blocked() bool {
	for _, f := range p.Findings {
		if f.Level == "blocker" {
			return true
		}
	}
	return false
}

// Evaluate applies the preflight rules to an account.
func Evaluate(a Account, now time.Time) Preflight {
	var p Preflight
	add := func(level, code, format string, args ...any) {
		p.Findings = append(p.Findings, Finding{Level: level, Code: code, Message: fmt.Sprintf(format, args...)})
	}
	if a.Disabled {
		add("blocker", "disabled", "The account is disabled in Active Directory.")
	}
	if a.LockedOut {
		add("blocker", "locked_out", "The account is locked out.")
	}
	if a.CannotChange {
		add("blocker", "cannot_change", `"User cannot change password" is set on the account. Clear it in Active Directory Users and Computers (Account tab), or have an admin change the password and submit it again.`)
	} else if !a.CannotChangeKnown {
		add("info", "cannot_change_unknown", `Could not read the account's permissions, so "User cannot change password" was not checked.`)
	}
	if a.MustChange {
		add("info", "must_change", `The account is set to "User must change password at next logon", which also skips the minimum password age. Patchwright changes the password without signing in first.`)
	} else if a.MinAge > 0 && !a.PwdLastSet.IsZero() {
		if ok := a.PwdLastSet.Add(a.MinAge); now.Before(ok) {
			at := ok.Add(time.Minute)
			p.RetryAt = &at
			add("blocker", "min_age", "The minimum password age (%s) has not passed since the password was last set (%s). Patchwright will try again after %s. To rotate sooner, reset the password in Active Directory with \"User must change password at next logon\" ticked and submit it again.",
				roundDur(a.MinAge), a.PwdLastSet.UTC().Format("2006-01-02 15:04 MST"), at.UTC().Format("2006-01-02 15:04 MST"))
		}
	}
	if a.HistoryLength > 0 {
		add("info", "history", "Password history remembers %d passwords. Patchwright generates a new random value each time, so reuse cannot happen.", a.HistoryLength)
	}
	return p
}

func roundDur(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%d days", d/(24*time.Hour))
	}
	return d.Round(time.Minute).String()
}
