package reports

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/wilminator/patchwright/internal/baseline"
	"github.com/wilminator/patchwright/internal/model"
)

// ---------------------------------------------------------------------
// Misconfigurations

// MisconfigRow is one configuration problem: something set up in a way
// that cannot work or does nothing, as opposed to a server that is merely
// behind on patches.
type MisconfigRow struct {
	Kind         string `json:"kind"`
	Severity     string `json:"severity"` // error: it cannot work | warning: it works but probably not as intended
	ServerID     *int64 `json:"server_id"`
	ServerName   string `json:"server_name"`
	GroupID      *int64 `json:"group_id"`
	GroupName    string `json:"group_name"`
	BaselineID   *int64 `json:"baseline_id"`
	BaselineName string `json:"baseline_name"`
	Message      string `json:"message"`
	Fix          string `json:"fix"`
}

var misconfigCols = []column[MisconfigRow]{
	{"severity", func(r MisconfigRow) string { return r.Severity }},
	{"kind", func(r MisconfigRow) string { return r.Kind }},
	{"server_id", func(r MisconfigRow) string { return fmtIDPtr(r.ServerID) }},
	{"server_name", func(r MisconfigRow) string { return r.ServerName }},
	{"group_id", func(r MisconfigRow) string { return fmtIDPtr(r.GroupID) }},
	{"group_name", func(r MisconfigRow) string { return r.GroupName }},
	{"baseline_id", func(r MisconfigRow) string { return fmtIDPtr(r.BaselineID) }},
	{"baseline_name", func(r MisconfigRow) string { return r.BaselineName }},
	{"message", func(r MisconfigRow) string { return r.Message }},
	{"fix", func(r MisconfigRow) string { return r.Fix }},
}

type mcServer struct {
	model.Server
	hasCred bool
	groups  []int64
}

type mcGroup struct {
	id      int64
	name    string
	ha      bool
	redund  string
	credID  *int64
	members []int64
}

type mcBaseline struct {
	baseline.Baseline
	entries   []baseline.Entry // newest approved revision
	hasApprov bool
}

type mcAssign struct {
	baselineID int64
	groupID    *int64
	serverID   *int64
	pinned     *int
}

// misconfigs runs every check over the whole configuration. It loads
// servers, groups, baselines and assignments once: a few thousand servers
// is a small working set, and every check needs more than one table.
func (h *Handler) misconfigs(ctx context.Context) ([]MisconfigRow, error) {
	servers := map[int64]*mcServer{}
	srvRows, err := h.DB.Query(ctx, `SELECT id, name, transports, credential_id IS NOT NULL, os_family, os_id, os_version, os_name FROM servers ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	var order []int64
	for srvRows.Next() {
		var s mcServer
		var hasCred bool
		if err := srvRows.Scan(&s.ID, &s.Name, &s.Transports, &hasCred, &s.OSFamily, &s.OSID, &s.OSVersion, &s.OSName); err != nil {
			srvRows.Close()
			return nil, err
		}
		s.hasCred = hasCred
		servers[s.ID] = &s
		order = append(order, s.ID)
	}
	srvRows.Close()
	if err := srvRows.Err(); err != nil {
		return nil, err
	}

	groups := map[int64]*mcGroup{}
	var gorder []int64
	gRows, err := h.DB.Query(ctx, `SELECT id, name, ha_cluster, redundancy, default_credential_id FROM groups ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	for gRows.Next() {
		var g mcGroup
		if err := gRows.Scan(&g.id, &g.name, &g.ha, &g.redund, &g.credID); err != nil {
			gRows.Close()
			return nil, err
		}
		groups[g.id] = &g
		gorder = append(gorder, g.id)
	}
	gRows.Close()
	if err := gRows.Err(); err != nil {
		return nil, err
	}
	mRows, err := h.DB.Query(ctx, `SELECT group_id, server_id FROM group_servers`)
	if err != nil {
		return nil, err
	}
	for mRows.Next() {
		var gid, sid int64
		if err := mRows.Scan(&gid, &sid); err != nil {
			mRows.Close()
			return nil, err
		}
		if g, ok := groups[gid]; ok {
			g.members = append(g.members, sid)
		}
		if s, ok := servers[sid]; ok {
			s.groups = append(s.groups, gid)
			if g := groups[gid]; g != nil && g.credID != nil {
				s.hasCred = true
			}
		}
	}
	mRows.Close()
	if err := mRows.Err(); err != nil {
		return nil, err
	}

	bases := map[int64]*mcBaseline{}
	var border []int64
	bRows, err := h.DB.Query(ctx, `SELECT b.id, b.name, b.kind, b.os_family, b.os_release,
		(SELECT entries FROM baseline_revisions r WHERE r.baseline_id = b.id AND r.approved ORDER BY rev DESC LIMIT 1)
		FROM baselines b ORDER BY b.name`)
	if err != nil {
		return nil, err
	}
	for bRows.Next() {
		var b mcBaseline
		var raw []byte
		if err := bRows.Scan(&b.ID, &b.Name, &b.Kind, &b.OSFamily, &b.OSRelease, &raw); err != nil {
			bRows.Close()
			return nil, err
		}
		if raw != nil {
			b.hasApprov = true
			_ = json.Unmarshal(raw, &b.entries)
		}
		bases[b.ID] = &b
		border = append(border, b.ID)
	}
	bRows.Close()
	if err := bRows.Err(); err != nil {
		return nil, err
	}
	var asg []mcAssign
	aRows, err := h.DB.Query(ctx, `SELECT baseline_id, group_id, server_id, pinned_rev FROM baseline_assignments ORDER BY id`)
	if err != nil {
		return nil, err
	}
	for aRows.Next() {
		var a mcAssign
		if err := aRows.Scan(&a.baselineID, &a.groupID, &a.serverID, &a.pinned); err != nil {
			aRows.Close()
			return nil, err
		}
		asg = append(asg, a)
	}
	aRows.Close()
	if err := aRows.Err(); err != nil {
		return nil, err
	}
	approved := map[[2]int64]bool{} // baseline, rev
	rvRows, err := h.DB.Query(ctx, `SELECT baseline_id, rev FROM baseline_revisions WHERE approved`)
	if err != nil {
		return nil, err
	}
	for rvRows.Next() {
		var bid, rev int64
		if err := rvRows.Scan(&bid, &rev); err != nil {
			rvRows.Close()
			return nil, err
		}
		approved[[2]int64{bid, rev}] = true
	}
	rvRows.Close()
	if err := rvRows.Err(); err != nil {
		return nil, err
	}

	var out []MisconfigRow
	srvRef := func(r *MisconfigRow, s *mcServer) {
		id := s.ID
		r.ServerID, r.ServerName = &id, s.Name
	}
	grpRef := func(r *MisconfigRow, g *mcGroup) {
		id := g.id
		r.GroupID, r.GroupName = &id, g.name
	}
	basRef := func(r *MisconfigRow, b *mcBaseline) {
		id := b.ID
		r.BaselineID, r.BaselineName = &id, b.Name
	}

	// Servers that cannot be reached for lack of a credential.
	for _, id := range order {
		s := servers[id]
		needs := false
		for _, t := range s.Transports {
			if t == "ssh" || t == "winrm" || t == "rpc" {
				needs = true
			}
		}
		if needs && !s.hasCred {
			r := MisconfigRow{Kind: "server_no_credential", Severity: "error",
				Message: "No credential: the server has none of its own and none of its groups sets a default, so scans and installs cannot connect.",
				Fix:     "Set a credential on the server, or a default credential on one of its groups."}
			srvRef(&r, s)
			out = append(out, r)
		}
	}

	// HA groups whose rule can never be met.
	for _, gid := range gorder {
		g := groups[gid]
		if !g.ha {
			continue
		}
		r := MisconfigRow{Kind: "ha_redundancy", Severity: "error"}
		grpRef(&r, g)
		red, err := model.ParseRedundancy(g.redund)
		switch {
		case err != nil:
			r.Message = fmt.Sprintf("The redundancy rule %q cannot be read: %v.", g.redund, err)
			r.Fix = "Use a rule such as N+1, 50%+1 or a number."
			out = append(out, r)
		case len(g.members) == 0:
			r.Message = "The HA cluster has no members."
			r.Fix = "Add the cluster's nodes to the group, or turn off the HA cluster setting."
			out = append(out, r)
		case red.MaxDown(len(g.members), 0) < 1:
			r.Message = fmt.Sprintf("With %d member(s) and the rule %s, no node may ever go offline, so a rolling reboot can never start.", len(g.members), red.String())
			r.Fix = "Add nodes, or relax the redundancy rule."
			out = append(out, r)
		}
	}

	// Baselines.
	assigned := map[int64]bool{}
	followers := map[int64]map[int64]bool{} // baseline -> servers
	for _, a := range asg {
		b := bases[a.baselineID]
		if b == nil {
			continue
		}
		assigned[b.ID] = true
		if followers[b.ID] == nil {
			followers[b.ID] = map[int64]bool{}
		}
		if a.serverID != nil {
			followers[b.ID][*a.serverID] = true
		} else if a.groupID != nil {
			if g := groups[*a.groupID]; g != nil {
				for _, sid := range g.members {
					followers[b.ID][sid] = true
				}
			}
		}
		if a.pinned != nil && !approved[[2]int64{b.ID, int64(*a.pinned)}] {
			r := MisconfigRow{Kind: "baseline_pin_unapproved", Severity: "error",
				Message: fmt.Sprintf("The assignment pins revision %d, which does not exist or is not approved, so the baseline cannot be resolved for its servers.", *a.pinned),
				Fix:     "Pin an approved revision, or follow the newest one."}
			basRef(&r, b)
			if a.groupID != nil && groups[*a.groupID] != nil {
				grpRef(&r, groups[*a.groupID])
			}
			if a.serverID != nil && servers[*a.serverID] != nil {
				srvRef(&r, servers[*a.serverID])
			}
			out = append(out, r)
		}
	}
	for _, bid := range border {
		b := bases[bid]
		if !assigned[bid] {
			continue
		}
		if !b.hasApprov {
			r := MisconfigRow{Kind: "baseline_no_revision", Severity: "warning",
				Message: "The baseline is assigned but has no approved revision, so it does nothing yet.",
				Fix:     "Approve a revision."}
			basRef(&r, b)
			out = append(out, r)
			continue
		}
		fs := followers[bid]
		var sids []int64
		for sid := range fs {
			if servers[sid] != nil {
				sids = append(sids, sid)
			}
		}
		sort.Slice(sids, func(i, j int) bool { return servers[sids[i]].Name < servers[sids[j]].Name })
		var misfit []int64
		for _, sid := range sids {
			ps := baseline.Problems(b.Baseline, b.entries, servers[sid].Server)
			if len(ps) == 0 {
				continue
			}
			misfit = append(misfit, sid)
			for _, p := range ps {
				r := MisconfigRow{Kind: p.Code, Severity: "warning", Message: p.Message,
					Fix: "Assign a baseline that fits this server, or widen this baseline's OS scope."}
				basRef(&r, b)
				srvRef(&r, servers[sid])
				out = append(out, r)
			}
		}
		if len(sids) > 0 && len(misfit) == len(sids) {
			r := MisconfigRow{Kind: "baseline_applies_to_nobody", Severity: "error",
				Message: fmt.Sprintf("The baseline is assigned to %d server(s) and fits none of them.", len(sids)),
				Fix:     "Check the baseline's OS family and release scope, and what it is assigned to."}
			basRef(&r, b)
			out = append(out, r)
		}
		if b.OSRelease == "" {
			if ms := baseline.EntryMarkers(b.entries); len(ms) > 0 {
				labels := make([]string, len(ms))
				for i, m := range ms {
					labels[i] = m.Label()
				}
				r := MisconfigRow{Kind: "baseline_unscoped", Severity: "warning",
					Message: fmt.Sprintf("The baseline has no release scope, but its versions name %s.", strings.Join(labels, " and ")),
					Fix:     "Set the baseline's OS release so other releases are left alone."}
				basRef(&r, b)
				out = append(out, r)
			}
		}
	}
	rot, err := h.rotationMisconfigs(ctx)
	if err != nil {
		return nil, err
	}
	out = append(out, rot...)
	ca, err := h.sshCAMisconfigs(ctx)
	if err != nil {
		return nil, err
	}
	out = append(out, ca...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity == "error"
		}
		return false
	})
	return out, nil
}

// inScope keeps the rows a group-scoped viewer may see: rows about their
// servers or groups. Rows about a baseline alone are global viewers' only.
func (rq *request) misconfigVisible(r MisconfigRow, servers map[int64][]int64) bool {
	if rq.groupID != nil {
		if r.GroupID != nil && *r.GroupID == *rq.groupID {
			return true
		}
		return r.ServerID != nil && slices.Contains(servers[*r.ServerID], *rq.groupID)
	}
	if rq.scope == nil {
		return true
	}
	if r.GroupID != nil && slices.Contains(rq.scope, *r.GroupID) {
		return true
	}
	if r.ServerID != nil {
		for _, g := range servers[*r.ServerID] {
			if slices.Contains(rq.scope, g) {
				return true
			}
		}
	}
	return false
}

func (h *Handler) misconfiguration(w http.ResponseWriter, r *http.Request, rq *request) error {
	all, err := h.misconfigs(r.Context())
	if err != nil {
		return err
	}
	members := map[int64][]int64{}
	if rq.scope != nil || rq.groupID != nil {
		rows, err := h.DB.Query(r.Context(), `SELECT server_id, group_id FROM group_servers`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var sid, gid int64
			if err := rows.Scan(&sid, &gid); err != nil {
				rows.Close()
				return err
			}
			members[sid] = append(members[sid], gid)
		}
		rows.Close()
	}
	sev, kind, q := rq.q.str("severity"), rq.q.str("kind"), strings.ToLower(rq.q.str("q"))
	rows := all[:0]
	summary := map[string]int{"error": 0, "warning": 0}
	for _, m := range all {
		if !rq.misconfigVisible(m, members) {
			continue
		}
		if sev != "" && m.Severity != sev || kind != "" && m.Kind != kind {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(m.ServerName+" "+m.GroupName+" "+m.BaselineName+" "+m.Message), q) {
			continue
		}
		summary[m.Severity]++
		rows = append(rows, m)
	}
	fetch := func(_ context.Context, limit, offset int) ([]MisconfigRow, error) {
		if offset >= len(rows) {
			return nil, nil
		}
		return rows[offset:min(offset+limit, len(rows))], nil
	}
	return respond(h, w, r, rq, "misconfigurations", misconfigCols, fetch, map[string]any{"summary": summary})
}

// rotationMisconfigs reports credentials whose automatic password rotation
// is not working: the last attempt failed, is waiting on password policy, or
// needs a person (the stored password was refused). A database without the
// rotation table has nothing to report.
func (h *Handler) rotationMisconfigs(ctx context.Context) ([]MisconfigRow, error) {
	var have bool
	chk, err := h.DB.Query(ctx, `SELECT to_regclass('credential_rotation') IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	if chk.Next() {
		err = chk.Scan(&have)
	}
	chk.Close()
	if err != nil || !have {
		return nil, err
	}
	rows, err := h.DB.Query(ctx, `SELECT c.name, r.last_status, r.last_message
		FROM credential_rotation r JOIN credentials c ON c.id = r.credential_id
		WHERE r.last_status IN ('failed', 'waiting', 'needs_attention') ORDER BY c.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MisconfigRow
	for rows.Next() {
		var name, status, msg string
		if err := rows.Scan(&name, &status, &msg); err != nil {
			return nil, err
		}
		r := MisconfigRow{Kind: "credential_rotation_" + status, Severity: "error",
			Message: fmt.Sprintf("Password rotation of credential %q: %s", name, msg),
			Fix:     "Open Credentials, check the rotation status, and fix what it names."}
		switch status {
		case "waiting":
			r.Severity = "warning"
			r.Fix = "Nothing to do: Patchwright retries when the password policy allows it."
		case "needs_attention":
			r.Fix = "Reset the account's password in Active Directory and submit it on the Credentials page (Replace secret); Patchwright rotates it again."
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// sshCAMisconfigs reports an SSH certificate authority whose rotation is not
// happening: the signing key is far older than the schedule allows (automatic
// rotation is off or failing), or a new key should have taken over and has
// not (the scheduler is not running). A database without the CA table, or an
// install that never created a key, has nothing to report.
func (h *Handler) sshCAMisconfigs(ctx context.Context) ([]MisconfigRow, error) {
	var have bool
	chk, err := h.DB.Query(ctx, `SELECT to_regclass('ssh_ca_keys') IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	if chk.Next() {
		err = chk.Scan(&have)
	}
	chk.Close()
	if err != nil || !have {
		return nil, err
	}
	var out []MisconfigRow
	var days int
	var overdue, stuck bool
	rows, err := h.DB.Query(ctx, `SELECT
			COALESCE((SELECT extract(day FROM now() - activated_at)::int FROM ssh_ca_keys WHERE state = 'active'), 0),
			EXISTS (SELECT 1 FROM ssh_ca_keys k, ssh_ca_settings s WHERE k.state = 'active'
				AND k.activated_at < now() - make_interval(days => s.rotate_days + s.overlap_days)),
			EXISTS (SELECT 1 FROM ssh_ca_keys WHERE state = 'pending' AND activate_at < now() - interval '1 day')`)
	if err != nil {
		return nil, err
	}
	if rows.Next() {
		err = rows.Scan(&days, &overdue, &stuck)
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	if overdue {
		out = append(out, MisconfigRow{Kind: "ssh_ca_overdue", Severity: "warning",
			Message: fmt.Sprintf("The SSH certificate authority's signing key is %d days old, past its rotation schedule.", days),
			Fix:     "Open Administration > SSH certificates: turn on automatic rotation, or press Rotate CA."})
	}
	if stuck {
		out = append(out, MisconfigRow{Kind: "ssh_ca_rotation_stuck", Severity: "error",
			Message: "A new SSH certificate authority key should have started signing more than a day ago and has not.",
			Fix:     "Check that a worker process is running (the rotation advances from there), or press Rotate CA on Administration > SSH certificates after the pending key is activated."})
	}
	return out, nil
}
