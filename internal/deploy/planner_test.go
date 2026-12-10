package deploy

import (
	"errors"
	"reflect"
	"testing"

	"github.com/wilminator/patchwright/internal/model"
)

func edge(a, b int64) model.RebootDependency {
	return model.RebootDependency{BeforeServerID: a, AfterServerID: b}
}

func TestPlanWaves(t *testing.T) {
	tests := []struct {
		name    string
		servers []int64
		deps    []model.RebootDependency
		max     int
		want    [][]int64
	}{
		{"no deps one wave", []int64{3, 1, 2}, nil, 0, [][]int64{{1, 2, 3}}},
		{"no deps max parallel", []int64{1, 2, 3, 4, 5}, nil, 2, [][]int64{{1, 2}, {3, 4}, {5}}},
		{"chain", []int64{1, 2, 3}, []model.RebootDependency{edge(1, 2), edge(2, 3)}, 0, [][]int64{{1}, {2}, {3}}},
		{
			// db(1) before app(2,3) before web(4); 5 is independent and so
			// goes in the first wave ("as early as possible").
			"diamond plus independent", []int64{1, 2, 3, 4, 5},
			[]model.RebootDependency{edge(1, 2), edge(1, 3), edge(2, 4), edge(3, 4)}, 0,
			[][]int64{{1, 5}, {2, 3}, {4}},
		},
		{
			"level split by parallelism", []int64{1, 2, 3, 4, 5},
			[]model.RebootDependency{edge(1, 5)}, 2,
			[][]int64{{1, 2}, {3, 4}, {5}},
		},
		{
			// Edge only touching outside servers is ignored.
			"outside edges ignored", []int64{1, 2}, []model.RebootDependency{edge(8, 9), edge(9, 1)}, 0,
			[][]int64{{1, 2}},
		},
		{
			// 1 -> 9 -> 2 with 9 not deployed still orders 1 before 2.
			"transitive through outside server", []int64{1, 2}, []model.RebootDependency{edge(1, 9), edge(9, 2)}, 0,
			[][]int64{{1}, {2}},
		},
		{"empty", nil, nil, 0, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := PlanWaves(tt.servers, tt.deps, tt.max)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPlanWavesCycles(t *testing.T) {
	tests := []struct {
		name    string
		servers []int64
		deps    []model.RebootDependency
		stuck   []int64
	}{
		{"two node", []int64{1, 2, 3}, []model.RebootDependency{edge(1, 2), edge(2, 1)}, []int64{1, 2}},
		{"self edge", []int64{1}, []model.RebootDependency{edge(1, 1)}, []int64{1}},
		{"downstream of cycle", []int64{1, 2, 3, 4}, []model.RebootDependency{edge(1, 2), edge(2, 3), edge(3, 2), edge(3, 4)}, []int64{2, 3, 4}},
		{"cycle through outside server", []int64{1, 2}, []model.RebootDependency{edge(1, 9), edge(9, 2), edge(2, 1)}, []int64{1, 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := PlanWaves(tt.servers, tt.deps, 0)
			if !errors.Is(err, ErrCycle) {
				t.Fatalf("want ErrCycle, got %v", err)
			}
			var ce *CycleError
			if !errors.As(err, &ce) || !reflect.DeepEqual(ce.ServerIDs, tt.stuck) {
				t.Fatalf("stuck = %v, want %v", ce, tt.stuck)
			}
		})
	}
}

func TestPrerequisites(t *testing.T) {
	got := prerequisites([]int64{1, 2, 3}, []model.RebootDependency{edge(1, 3), edge(2, 9), edge(9, 3)})
	want := map[int64][]int64{3: {1, 2}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
