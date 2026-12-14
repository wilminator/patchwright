package deploy

// HA clusters (docs/deployments.md "HA clusters").
//
// A group marked ha_cluster holds the nodes of one highly available
// service: a Windows failover cluster, a Pacemaker pair, a pool of web
// servers behind a load balancer. Rebooting two of them at once is an
// outage even when nothing else depends on them, so during the reboot
// phase:
//
//   - the group's redundancy rule ("N+1", "Majority", "3"; model.Redundancy)
//     says how many members must stay online. Members already offline at
//     start (last scan failed) use up that budget. What is left is how many
//     may be between "about to reboot" and "back online" at any moment (a
//     counting semaphore per cluster). If nothing is left, members are
//     skipped instead of rebooted;
//   - a rebooted node counts as online again only after it has answered for
//     SettleSeconds (default 5 minutes) and its validation passed;
//   - once a member fails, members that have not started their reboot are
//     skipped, so a bad patch never takes down more nodes than allowed;
//   - an optional drain script runs on a node right before its reboot
//     (move roles/VMs away, enter standby) and a resume script after it
//     validated (rejoin). A failed node stays drained on purpose: it is
//     safer out of the cluster than back in it.
//
// The order among members is not fixed (whichever is ready first goes),
// unlike chaining them with dependencies, so one slow node does not hold
// up the rest and one failed node does not need a dependency rewrite.
//
// A server in two clusters takes a slot in both. Slots are always taken
// in group-id order, so two servers can never each hold one cluster's
// slot while waiting for the other's (no deadlock).

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/wilminator/patchwright/internal/model"
)

// ClusterPolicy is one HA-cluster group's rule, frozen when a deployment
// starts (like Waves and Prereqs) so editing the group mid-run cannot
// change a rollout in flight.
type ClusterPolicy struct {
	GroupID     int64  `json:"group_id"`
	Name        string `json:"name"`
	Redundancy  string `json:"redundancy"`   // as configured, normalized
	Size        int    `json:"size"`         // all members of the group
	AlreadyDown int    `json:"already_down"` // members offline at start
	// MaxDown is how many members this run may have down at once:
	// Size - MinOnline - AlreadyDown. Below 1, members are skipped.
	MaxDown   int            `json:"max_down"`
	SettleSec int            `json:"settle_sec"`
	Members   []int64        `json:"members"` // deployment targets in the group, sorted
	Drain     *ValidationRef `json:"drain,omitempty"`
	Validate  *ValidationRef `json:"validate,omitempty"` // cluster health check, after settling
	Resume    *ValidationRef `json:"resume,omitempty"`
}

// clusterPolicies picks the HA-cluster groups with at least one target and
// pins their drain/resume scripts to the current version.
func (o *Orchestrator) clusterPolicies(ctx context.Context, groups []model.Group, targets []int64) ([]ClusterPolicy, error) {
	in := map[int64]bool{}
	for _, t := range targets {
		in[t] = true
	}
	pin := func(id *int64, what string, g model.Group) (*ValidationRef, error) {
		if id == nil {
			return nil, nil
		}
		s, err := o.Repo.GetScript(ctx, *id, 0)
		if err != nil {
			return nil, fmt.Errorf("group %q %s script %d: %w", g.Name, what, *id, err)
		}
		ref := &ValidationRef{ScriptID: s.ID, Version: s.Version}
		// The group's settings for the script are pinned with it, so a run
		// keeps the values it started with.
		if ps, ok := o.Repo.(ParamStore); ok {
			if ref.Params, err = ps.GetScriptParams(ctx, "group", g.ID, s.ID); err != nil {
				return nil, fmt.Errorf("group %q %s script settings: %w", g.Name, what, err)
			}
		}
		return ref, nil
	}
	var out []ClusterPolicy
	for _, g := range groups {
		if !g.HACluster {
			continue
		}
		var members []int64
		for _, s := range g.ServerIDs {
			if in[s] {
				members = append(members, s)
			}
		}
		if len(members) == 0 {
			continue
		}
		slices.Sort(members)
		red, err := model.ParseRedundancy(g.Redundancy)
		if err != nil {
			return nil, fmt.Errorf("group %q: %w", g.Name, err)
		}
		// A member whose last scan failed is probably offline already, and
		// it counts against the cluster's redundancy.
		down := 0
		for _, s := range g.ServerIDs {
			srv, err := o.Inventory.GetServer(ctx, s)
			if err != nil || srv.LastScanStatus == "error" {
				down++
			}
		}
		settle := g.SettleSeconds
		if settle <= 0 {
			settle = 300
		}
		cp := ClusterPolicy{
			GroupID: g.ID, Name: g.Name, Redundancy: red.Text, Size: len(g.ServerIDs),
			AlreadyDown: down, MaxDown: red.MaxDown(len(g.ServerIDs), down), SettleSec: settle, Members: members,
		}
		if cp.Drain, err = pin(g.DrainScriptID, "drain", g); err != nil {
			return nil, err
		}
		if cp.Validate, err = pin(g.ValidationScriptID, "validation", g); err != nil {
			return nil, err
		}
		if cp.Resume, err = pin(g.ResumeScriptID, "resume", g); err != nil {
			return nil, err
		}
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b ClusterPolicy) int { return int(a.GroupID - b.GroupID) })
	return out, nil
}

// clusterState is the in-memory side of the policies for one run.
type clusterState struct {
	of   map[int64][]*ClusterPolicy // server -> its clusters, in group-id order
	slot map[int64]chan struct{}    // group -> semaphore (capacity MaxDown)
}

func newClusterState(cps []ClusterPolicy) clusterState {
	cs := clusterState{of: map[int64][]*ClusterPolicy{}, slot: map[int64]chan struct{}{}}
	for i := range cps {
		cp := &cps[i]
		cs.slot[cp.GroupID] = make(chan struct{}, max(cp.MaxDown, 1))
		for _, m := range cp.Members {
			cs.of[m] = append(cs.of[m], cp)
		}
	}
	return cs
}

// enterClusters takes a slot in every cluster the server belongs to,
// waiting while too many nodes are down. It returns a release func (always
// non-nil) and, when check is set, a skip reason if another member of one
// of its clusters has failed.
func (r *run) enterClusters(ctx context.Context, id int64, check bool) (func(), string, error) {
	var held []chan struct{}
	release := func() {
		for _, ch := range held {
			<-ch
		}
		held = nil
	}
	if check {
		for _, cp := range r.clusters.of[id] {
			if cp.MaxDown < 1 {
				return func() {}, fmt.Sprintf("HA cluster %q: redundancy %s of %d members leaves no room to reboot (%d already offline)",
					cp.Name, cp.Redundancy, cp.Size, cp.AlreadyDown), nil
			}
		}
	}
	for _, cp := range r.clusters.of[id] {
		ch := r.clusters.slot[cp.GroupID]
		select {
		case ch <- struct{}{}:
			held = append(held, ch)
		case <-ctx.Done():
			release()
			return func() {}, "", errAborted
		}
	}
	if check {
		if reason := r.clusterFailed(id); reason != "" {
			release()
			return func() {}, reason, nil
		}
	}
	return release, "", nil
}

// clusterFailed returns a skip reason if any other member of one of id's
// clusters ended failed.
func (r *run) clusterFailed(id int64) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, cp := range r.clusters.of[id] {
		var bad []string
		for _, m := range cp.Members {
			if ps := r.servers[m]; m != id && ps != nil && ps.Stage == StageFailed {
				bad = append(bad, fmt.Sprint(m))
			}
		}
		if len(bad) > 0 {
			return fmt.Sprintf("HA cluster %q: node %s failed; not taking down more nodes", cp.Name, strings.Join(bad, ", "))
		}
	}
	return ""
}

// settle is how long a rebooted node must stay up before it counts as
// online again: the longest SettleSec of its clusters (0 if none).
func (r *run) settle(id int64) time.Duration {
	var d int
	for _, cp := range r.clusters.of[id] {
		d = max(d, cp.SettleSec)
	}
	return time.Duration(d) * time.Second
}

// hook runs every cluster's drain, validation or resume script for the
// server and returns their combined output. kind is "drain", "validation"
// or "resume".
func (r *run) hook(ctx context.Context, id int64, kind string) (string, error) {
	var out strings.Builder
	for _, cp := range r.clusters.of[id] {
		ref := cp.Drain
		switch kind {
		case "validation":
			ref = cp.Validate
		case "resume":
			ref = cp.Resume
		}
		if ref == nil {
			continue
		}
		o, err := r.o.Validator.RunHook(ctx, id, *ref)
		fmt.Fprintf(&out, "== %s (cluster %q)\n%s", kind, cp.Name, o)
		if err != nil {
			return out.String(), fmt.Errorf("cluster %q %s script: %w", cp.Name, kind, err)
		}
	}
	return out.String(), nil
}
