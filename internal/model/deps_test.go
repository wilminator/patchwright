package model

import (
	"slices"
	"testing"
)

func TestRebootDependencyValid(t *testing.T) {
	cases := []struct {
		d    RebootDependency
		want bool
	}{
		{RebootDependency{BeforeServerID: 1, AfterServerID: 2}, true},
		{RebootDependency{BeforeGroupID: 1, AfterServerID: 2}, true},
		{RebootDependency{BeforeServerID: 1, AfterGroupID: 2}, true},
		{RebootDependency{BeforeGroupID: 1, AfterGroupID: 2}, true},
		{RebootDependency{BeforeServerID: 1, BeforeGroupID: 1, AfterServerID: 2}, false},
		{RebootDependency{AfterServerID: 2}, false},
		{RebootDependency{BeforeServerID: -1, AfterServerID: 2}, false},
	}
	for _, c := range cases {
		if got := c.d.Valid(); got != c.want {
			t.Errorf("%+v: Valid() = %v, want %v", c.d, got, c.want)
		}
	}
}

func TestExpandRebootDependencies(t *testing.T) {
	groups := map[int64][]int64{1: {10, 11}, 2: {20, 21}}
	got := ExpandRebootDependencies([]RebootDependency{
		{BeforeServerID: 5, AfterServerID: 6}, // plain edge stays
		{BeforeGroupID: 1, AfterGroupID: 2},   // group -> group
		{BeforeServerID: 7, AfterGroupID: 1},  // server -> group
	}, groups)
	want := []RebootDependency{
		{BeforeServerID: 5, AfterServerID: 6},
		{BeforeServerID: groupOutNode(1), AfterServerID: groupInNode(2)},
		{BeforeServerID: 7, AfterServerID: groupInNode(1)},
		{BeforeServerID: 10, AfterServerID: groupOutNode(1)},
		{BeforeServerID: 11, AfterServerID: groupOutNode(1)},
		{BeforeServerID: groupInNode(1), AfterServerID: 10},
		{BeforeServerID: groupInNode(1), AfterServerID: 11},
		{BeforeServerID: groupInNode(2), AfterServerID: 20},
		{BeforeServerID: groupInNode(2), AfterServerID: 21},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	for _, d := range got {
		if d.HasGroup() {
			t.Fatalf("expanded edge still has a group end: %+v", d)
		}
	}
	if groupOutNode(1) == groupInNode(1) || groupInNode(1) == groupOutNode(2) || !IsVirtualNode(groupInNode(3)) {
		t.Fatal("virtual node ids collide")
	}
}
