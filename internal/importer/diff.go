package importer

import (
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/wilminator/patchwright/internal/model"
)

// Status is a candidate's verdict in a preview.
type Status string

const (
	StatusNew       Status = "new"       // no matching server: apply creates one
	StatusUpdate    Status = "update"    // matches a server that apply will change
	StatusUnchanged Status = "unchanged" // matches a server; nothing to do
	StatusConflict  Status = "conflict"  // matching is ambiguous: a human must decide
	StatusInvalid   Status = "invalid"   // the candidate itself is bad (CSV row errors)
)

// Change is one field apply would change on an existing server.
type Change struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// Item is a candidate plus the preview's verdict on it.
type Item struct {
	Candidate
	Status    Status   `json:"status"`
	ServerID  *int64   `json:"server_id,omitempty"`  // the matched server
	MatchedBy string   `json:"matched_by,omitempty"` // source_id | address | name
	Changes   []Change `json:"changes,omitempty"`
	Reason    string   `json:"reason,omitempty"` // why conflict / invalid
	Warnings  []string `json:"warnings,omitempty"`
	// Applied is set on apply runs only: created | updated | unchanged |
	// skipped | failed. Reason then explains skipped/failed.
	Applied string `json:"applied,omitempty"`
}

// Missing is a server linked to this source that the source no longer
// reports. It is only reported, never deleted (see package doc).
type Missing struct {
	ServerID int64  `json:"server_id"`
	Name     string `json:"name"`
	Address  string `json:"address"`
	Origin   string `json:"origin"`
	SourceID string `json:"source_id"`
}

// Summary counts a preview or apply. It is stored with each run and shown
// as the source's "last run".
type Summary struct {
	Total     int `json:"total"`
	New       int `json:"new"`
	Update    int `json:"update"`
	Unchanged int `json:"unchanged"`
	Conflict  int `json:"conflict"`
	Invalid   int `json:"invalid"`
	Missing   int `json:"missing"`
	// Apply only:
	Created int `json:"created,omitempty"`
	Updated int `json:"updated,omitempty"`
	Linked  int `json:"linked,omitempty"` // unchanged servers newly linked/confirmed
	Skipped int `json:"skipped,omitempty"`
	Failed  int `json:"failed,omitempty"`
}

// Link records that server ServerID is the machine Origin knows as
// ExternalID. SourceID is the saved import source that last saw it (nil
// for CSV), which scopes the "missing" report to that source.
type Link struct {
	ServerID   int64  `json:"server_id"`
	Origin     string `json:"origin"`
	ExternalID string `json:"external_id"`
	SourceID   *int64 `json:"source_id"`
	// Name and Address are what the source reported at the last apply.
	// They let a later run tell "the source changed it" (follow it) from
	// "an admin changed it in Patchwright" (keep the admin's value).
	Name    string `json:"name"`
	Address string `json:"address"`
}

// State is everything Diff compares candidates with. The service loads it
// fresh for every preview and again for every apply, so an apply never
// acts on a stale picture.
type State struct {
	Servers     []model.Server
	Links       []Link
	Groups      []model.Group
	Credentials []model.Credential
}

// validTransports are the transport names model.Server accepts.
var validTransports = map[string]bool{"ssh": true, "winrm": true, "rpc": true, "agent": true}

// Diff labels each candidate. scope is the saved source the candidates
// came from (nil for CSV); servers linked to that source but absent from
// cands are returned as missing.
//
// Matching order is source_id (via links), then address, then name. The
// link wins because it survives IP and name changes; address beats name
// because two machines rarely share an IP but often share a short name
// across domains. Any ambiguity becomes a conflict rather than a guess:
// attaching a cloud VM's identity to the wrong server would later make
// Patchwright snapshot or patch the wrong machine.
func Diff(cands []Candidate, st State, scope *int64) ([]Item, []Missing) {
	byID := map[int64]*model.Server{}
	for i := range st.Servers {
		byID[st.Servers[i].ID] = &st.Servers[i]
	}
	linkOf := map[string]Link{}       // origin\x00externalID -> link
	serverLinks := map[int64][]Link{} // server -> its links
	for _, l := range st.Links {
		linkOf[l.Origin+"\x00"+l.ExternalID] = l
		serverLinks[l.ServerID] = append(serverLinks[l.ServerID], l)
	}
	groupNames := map[string]int64{}
	for _, g := range st.Groups {
		groupNames[strings.ToLower(g.Name)] = g.ID
	}
	credNames := map[string]bool{}
	for _, c := range st.Credentials {
		credNames[strings.ToLower(c.Name)] = true
	}

	items := make([]Item, 0, len(cands))
	seenKey := map[string]bool{}
	claimed := map[int64]string{} // server id -> key of the candidate that matched it
	present := map[string]bool{}

	for _, c := range cands {
		it := Item{Candidate: c}
		if c.SourceID != "" {
			present[c.Origin+"\x00"+c.SourceID] = true
		}
		it.Errors = append(it.Errors, validate(c, credNames)...)
		switch {
		case len(it.Errors) > 0:
			it.Status, it.Reason = StatusInvalid, strings.Join(it.Errors, "; ")
		case seenKey[c.Key]:
			it.Status, it.Reason = StatusConflict, "duplicate of an earlier entry in this import"
		default:
			matchCandidate(&it, st, byID, linkOf, serverLinks, groupNames)
		}
		seenKey[c.Key] = true

		if it.ServerID != nil && it.Status != StatusConflict {
			if other, ok := claimed[*it.ServerID]; ok {
				it.Status = StatusConflict
				it.Reason = fmt.Sprintf("server %d is already matched by %q in this import", *it.ServerID, other)
			} else {
				claimed[*it.ServerID] = c.Key
			}
		}
		for _, g := range c.Groups {
			if _, ok := groupNames[strings.ToLower(g)]; !ok {
				it.Warnings = append(it.Warnings, fmt.Sprintf("group %q does not exist (created on apply only with create_groups)", g))
			}
		}
		items = append(items, it)
	}

	var missing []Missing
	if scope != nil {
		for _, l := range st.Links {
			if l.SourceID == nil || *l.SourceID != *scope || present[l.Origin+"\x00"+l.ExternalID] {
				continue
			}
			m := Missing{ServerID: l.ServerID, Origin: l.Origin, SourceID: l.ExternalID}
			if s := byID[l.ServerID]; s != nil {
				m.Name, m.Address = s.Name, s.Address
			}
			missing = append(missing, m)
		}
	}
	return items, missing
}

// validate checks what a candidate must have before it can become a server.
func validate(c Candidate, credNames map[string]bool) []string {
	var errs []string
	if c.Errors != nil {
		return nil // already reported by the source (CSV parser)
	}
	if strings.TrimSpace(c.Name) == "" && strings.TrimSpace(c.Address) == "" {
		errs = append(errs, "name or address is required")
	}
	if c.Port < 0 || c.Port > 65535 {
		errs = append(errs, fmt.Sprintf("port %d out of range", c.Port))
	}
	for _, t := range c.Transports {
		if !validTransports[t] {
			errs = append(errs, fmt.Sprintf("unknown transport %q (use ssh, winrm, rpc or agent)", t))
		}
	}
	if c.Credential != "" && !credNames[strings.ToLower(c.Credential)] {
		errs = append(errs, fmt.Sprintf("credential %q does not exist", c.Credential))
	}
	return errs
}

// matchCandidate fills Status, ServerID, MatchedBy and Changes.
func matchCandidate(it *Item, st State, byID map[int64]*model.Server, linkOf map[string]Link, serverLinks map[int64][]Link, groups map[string]int64) {
	c := it.Candidate
	// 1. The link: this exact machine was imported before.
	if c.SourceID != "" {
		if l, ok := linkOf[c.Origin+"\x00"+c.SourceID]; ok {
			if s := byID[l.ServerID]; s != nil {
				setMatch(it, s, "source_id", &l, groups)
				return
			}
		}
	}
	// 2./3. Address, then name. Collect every server that matches either
	// so we can detect "address says A, name says B".
	var byAddr, byName []*model.Server
	for i := range st.Servers {
		s := &st.Servers[i]
		if c.Address != "" && sameAddress(s.Address, c.Address) {
			byAddr = append(byAddr, s)
		}
		if c.Name != "" && strings.EqualFold(s.Name, c.Name) {
			byName = append(byName, s)
		}
	}
	var pick *model.Server
	var how string
	switch {
	case len(byAddr) > 1:
		it.Status, it.Reason = StatusConflict, fmt.Sprintf("%d servers have address %s", len(byAddr), c.Address)
		return
	case len(byAddr) == 1:
		pick, how = byAddr[0], "address"
		if len(byName) == 1 && byName[0].ID != pick.ID {
			it.Status = StatusConflict
			it.Reason = fmt.Sprintf("address matches server %q but name matches server %q", pick.Name, byName[0].Name)
			return
		}
	case len(byName) > 1:
		it.Status, it.Reason = StatusConflict, fmt.Sprintf("%d servers are named %s", len(byName), c.Name)
		return
	case len(byName) == 1:
		pick, how = byName[0], "name"
	default:
		it.Status = StatusNew
		return
	}
	// A server already linked to a *different* machine of the same origin
	// is a reused IP or name (e.g. a terminated EC2 instance's IP handed
	// to a new one). Re-pointing it silently would be wrong.
	if c.SourceID != "" {
		for _, l := range serverLinks[pick.ID] {
			if l.Origin == c.Origin && l.ExternalID != c.SourceID {
				it.Status = StatusConflict
				it.Reason = fmt.Sprintf("server %q (matched by %s) is already linked to %s %s", pick.Name, how, l.Origin, l.ExternalID)
				return
			}
		}
	}
	setMatch(it, pick, how, nil, groups)
}

// setMatch records the match and works out what apply would change.
//
// What apply changes on an existing server is deliberately narrow:
//   - name and address only when matched by source_id (link), and only
//     while the server still has the value the source reported last
//     time. So a re-IP'd VM is followed, but a name or address an admin
//     set by hand (or a server adopted by address match) is kept.
//   - port when the candidate sets one (CSV).
//   - tags and groups are only added, never removed.
//
// Transports and credentials are never changed on existing servers: the
// admin may have tuned them, and a wrong credential locks us out.
func setMatch(it *Item, s *model.Server, how string, link *Link, groups map[string]int64) {
	id := s.ID
	it.ServerID, it.MatchedBy = &id, how
	c := it.Candidate
	var ch []Change
	if link != nil {
		if c.Name != "" && c.Name != s.Name && link.Name != "" && strings.EqualFold(s.Name, link.Name) {
			ch = append(ch, Change{"name", s.Name, c.Name})
		}
		if c.Address != "" && !sameAddress(c.Address, s.Address) && sameAddress(s.Address, link.Address) {
			ch = append(ch, Change{"address", s.Address, c.Address})
		}
	}
	if c.Port != 0 && c.Port != s.Port {
		ch = append(ch, Change{"port", fmt.Sprint(s.Port), fmt.Sprint(c.Port)})
	}
	for _, t := range c.Tags {
		if !containsFold(s.Tags, t) {
			ch = append(ch, Change{"tags", "", "+" + t})
		}
	}
	for _, g := range c.Groups {
		if gid, ok := groups[strings.ToLower(g)]; ok && !slices.Contains(s.GroupIDs, gid) {
			ch = append(ch, Change{"groups", "", "+" + g})
		}
	}
	it.Changes = ch
	it.Status = StatusUnchanged
	if len(ch) > 0 {
		it.Status = StatusUpdate
	}
}

// sameAddress compares IPs numerically (so "10.0.0.01"-style or IPv6
// spellings match) and names case-insensitively.
func sameAddress(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	ia, ib := net.ParseIP(a), net.ParseIP(b)
	if ia != nil || ib != nil {
		return ia != nil && ib != nil && ia.Equal(ib)
	}
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

func containsFold(list []string, v string) bool {
	return slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(x, v) })
}

// Summarize counts items by status.
func Summarize(items []Item, missing []Missing) Summary {
	s := Summary{Total: len(items), Missing: len(missing)}
	for _, it := range items {
		switch it.Status {
		case StatusNew:
			s.New++
		case StatusUpdate:
			s.Update++
		case StatusUnchanged:
			s.Unchanged++
		case StatusConflict:
			s.Conflict++
		case StatusInvalid:
			s.Invalid++
		}
	}
	return s
}
