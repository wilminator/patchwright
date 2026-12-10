package deploy

import (
	"errors"
	"fmt"
	"sort"

	"github.com/wilminator/patchwright/internal/model"
)

// ErrCycle is returned when the reboot dependencies among a deployment's
// servers form a loop, so no valid reboot order exists.
var ErrCycle = errors.New("reboot dependencies contain a cycle")

// CycleError lists the servers that could not be ordered (every server on
// or downstream of a cycle).
type CycleError struct{ ServerIDs []int64 }

func (e *CycleError) Error() string {
	return fmt.Sprintf("%v among servers %v", ErrCycle, e.ServerIDs)
}

// Unwrap lets callers use errors.Is(err, ErrCycle).
func (e *CycleError) Unwrap() error { return ErrCycle }

// PlanWaves orders servers into reboot waves.
//
// An edge {Before: A, After: B} means B may reboot only after A rebooted
// and passed validation. PlanWaves runs Kahn's algorithm level by level:
// wave 0 holds every server with no unfinished prerequisite, wave 1 those
// whose prerequisites are all in wave 0, and so on. Taking whole levels at a
// time is what makes "servers without dependencies run as early as
// possible".
//
// Each level is then split into chunks of at most maxParallel servers
// (0 = unlimited), so the result is a flat list of waves the orchestrator
// can run one after another.
//
// Edges may mention servers that are not in this deployment. Those servers
// will not reboot, so they impose no wait themselves, but they still carry
// order: with A → X → B and X outside the deployment, B must still wait for
// A. We therefore follow edges through outside servers when building the
// graph. The input order of servers does not matter; output is sorted by id
// within each wave so plans are deterministic.
func PlanWaves(servers []int64, deps []model.RebootDependency, maxParallel int) ([][]int64, error) {
	in := make(map[int64]bool, len(servers))
	for _, s := range servers {
		in[s] = true
	}
	// Full adjacency including outside servers.
	adj := map[int64][]int64{}
	for _, d := range deps {
		if d.BeforeServerID == d.AfterServerID {
			if in[d.BeforeServerID] {
				return nil, &CycleError{ServerIDs: []int64{d.BeforeServerID}}
			}
			continue
		}
		adj[d.BeforeServerID] = append(adj[d.BeforeServerID], d.AfterServerID)
	}

	// Edges restricted to deployment servers, with transitivity through
	// outside servers (DFS that only passes through outside nodes).
	succ := map[int64]map[int64]bool{}
	indeg := map[int64]int{}
	for s := range in {
		indeg[s] += 0
		seen := map[int64]bool{}
		stack := append([]int64(nil), adj[s]...)
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if seen[n] {
				continue
			}
			seen[n] = true
			if in[n] {
				if succ[s] == nil {
					succ[s] = map[int64]bool{}
				}
				if n == s {
					return nil, &CycleError{ServerIDs: []int64{s}}
				}
				if !succ[s][n] {
					succ[s][n] = true
					indeg[n]++
				}
				continue // stop: n's own successors are handled from n
			}
			stack = append(stack, adj[n]...)
		}
	}

	var levels [][]int64
	var ready []int64
	for s := range in {
		if indeg[s] == 0 {
			ready = append(ready, s)
		}
	}
	placed := 0
	for len(ready) > 0 {
		sortIDs(ready)
		levels = append(levels, ready)
		placed += len(ready)
		var next []int64
		for _, s := range ready {
			for n := range succ[s] {
				indeg[n]--
				if indeg[n] == 0 {
					next = append(next, n)
				}
			}
		}
		ready = next
	}
	if placed != len(in) {
		var stuck []int64
		for s := range in {
			if indeg[s] > 0 {
				stuck = append(stuck, s)
			}
		}
		sortIDs(stuck)
		return nil, &CycleError{ServerIDs: stuck}
	}

	var waves [][]int64
	for _, lvl := range levels {
		if maxParallel <= 0 || len(lvl) <= maxParallel {
			waves = append(waves, lvl)
			continue
		}
		for i := 0; i < len(lvl); i += maxParallel {
			end := min(i+maxParallel, len(lvl))
			waves = append(waves, lvl[i:end:end])
		}
	}
	return waves, nil
}

// prerequisites returns, for each deployment server, the deployment servers
// that must finish (reboot + validate) before it may reboot. It uses the
// same through-outside-servers rule as PlanWaves. The orchestrator uses it
// to skip a server whose prerequisite failed.
func prerequisites(servers []int64, deps []model.RebootDependency) map[int64][]int64 {
	in := map[int64]bool{}
	for _, s := range servers {
		in[s] = true
	}
	adj := map[int64][]int64{}
	for _, d := range deps {
		adj[d.BeforeServerID] = append(adj[d.BeforeServerID], d.AfterServerID)
	}
	pre := map[int64][]int64{}
	for s := range in {
		seen := map[int64]bool{}
		stack := append([]int64(nil), adj[s]...)
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if seen[n] || n == s {
				continue
			}
			seen[n] = true
			if in[n] {
				pre[n] = append(pre[n], s)
				continue
			}
			stack = append(stack, adj[n]...)
		}
	}
	for k := range pre {
		sortIDs(pre[k])
	}
	return pre
}

func sortIDs(ids []int64) { sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] }) }
