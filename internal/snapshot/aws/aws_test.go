package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	"github.com/wilminator/patchwright/internal/snapshot"
)

// fakeEC2 is an in-memory EC2 that models just enough state (instances,
// volumes, attachments, snapshots, root-volume tasks) to check that the
// provider drives the API in the right order.
type fakeEC2 struct {
	mu        sync.Mutex
	instances map[string]*types.Instance
	volumes   map[string]*types.Volume
	snaps     map[string]*types.Snapshot
	tasks     map[string]int // polls seen
	rootSwaps []string       // snapshot ids used for root replacement
	calls     []string
	n         int
}

func (f *fakeEC2) id(prefix string) string { f.n++; return fmt.Sprintf("%s-%04d", prefix, f.n) }

func newFake() *fakeEC2 {
	f := &fakeEC2{instances: map[string]*types.Instance{}, volumes: map[string]*types.Volume{}, snaps: map[string]*types.Snapshot{}, tasks: map[string]int{}}
	f.addInstance("i-web", "web1", "10.0.0.1", "ip-10-0-0-1.ec2.internal")
	f.addInstance("i-db", "db1", "10.0.0.2", "ip-10-0-0-2.ec2.internal")
	return f
}

func (f *fakeEC2) addInstance(id, name, ip, dns string) {
	in := &types.Instance{
		InstanceId: awssdk.String(id), PrivateIpAddress: awssdk.String(ip), PrivateDnsName: awssdk.String(dns),
		Tags:           []types.Tag{{Key: awssdk.String("Name"), Value: awssdk.String(name)}},
		State:          &types.InstanceState{Name: types.InstanceStateNameRunning},
		RootDeviceName: awssdk.String("/dev/xvda"), Placement: &types.Placement{AvailabilityZone: awssdk.String("us-east-1a")},
	}
	for _, dev := range []string{"/dev/xvda", "/dev/sdf"} {
		vid := f.id("vol")
		f.volumes[vid] = &types.Volume{VolumeId: awssdk.String(vid), State: types.VolumeStateInUse, VolumeType: types.VolumeTypeGp3, Iops: awssdk.Int32(3000), Throughput: awssdk.Int32(125)}
		in.BlockDeviceMappings = append(in.BlockDeviceMappings, types.InstanceBlockDeviceMapping{DeviceName: awssdk.String(dev), Ebs: &types.EbsInstanceBlockDevice{VolumeId: awssdk.String(vid)}})
	}
	f.instances[id] = in
}

type apiErr struct{ code string }

func (e apiErr) Error() string                 { return e.code }
func (e apiErr) ErrorCode() string             { return e.code }
func (e apiErr) ErrorMessage() string          { return e.code }
func (e apiErr) ErrorFault() smithy.ErrorFault { return smithy.FaultClient }

func tag(in *types.Instance, k string) string {
	for _, t := range in.Tags {
		if *t.Key == k {
			return *t.Value
		}
	}
	return ""
}

func (f *fakeEC2) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []types.Instance
	for id, inst := range f.instances {
		if len(in.InstanceIds) > 0 && !slices.Contains(in.InstanceIds, id) {
			continue
		}
		ok := true
		for _, flt := range in.Filters {
			var v string
			switch *flt.Name {
			case "instance-state-name":
				v = string(inst.State.Name)
			case "private-ip-address":
				v = *inst.PrivateIpAddress
			case "ip-address":
				v = awssdk.ToString(inst.PublicIpAddress)
			case "private-dns-name":
				v = *inst.PrivateDnsName
			case "tag:Name":
				v = tag(inst, "Name")
			}
			ok = ok && slices.Contains(flt.Values, v)
		}
		if ok {
			out = append(out, *inst)
		}
	}
	if len(in.InstanceIds) > 0 && len(out) == 0 {
		return nil, apiErr{"InvalidInstanceID.NotFound"}
	}
	return &ec2.DescribeInstancesOutput{Reservations: []types.Reservation{{Instances: out}}}, nil
}

func (f *fakeEC2) DescribeVolumes(_ context.Context, in *ec2.DescribeVolumesInput, _ ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []types.Volume
	for _, id := range in.VolumeIds {
		if v, ok := f.volumes[id]; ok {
			out = append(out, *v)
		}
	}
	return &ec2.DescribeVolumesOutput{Volumes: out}, nil
}

// DescribeSnapshots reports "pending" once, then "completed".
func (f *fakeEC2) DescribeSnapshots(_ context.Context, in *ec2.DescribeSnapshotsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSnapshotsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []types.Snapshot
	for _, id := range in.SnapshotIds {
		s := f.snaps[id]
		out = append(out, *s)
		s.State = types.SnapshotStateCompleted
	}
	return &ec2.DescribeSnapshotsOutput{Snapshots: out}, nil
}

func (f *fakeEC2) CreateSnapshots(_ context.Context, in *ec2.CreateSnapshotsInput, _ ...func(*ec2.Options)) (*ec2.CreateSnapshotsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "CreateSnapshots")
	inst := f.instances[*in.InstanceSpecification.InstanceId]
	var out []types.SnapshotInfo
	for _, m := range inst.BlockDeviceMappings {
		sid := f.id("snap")
		f.snaps[sid] = &types.Snapshot{SnapshotId: awssdk.String(sid), VolumeId: m.Ebs.VolumeId, State: types.SnapshotStatePending, Tags: in.TagSpecifications[0].Tags}
		out = append(out, types.SnapshotInfo{SnapshotId: awssdk.String(sid), VolumeId: m.Ebs.VolumeId})
	}
	return &ec2.CreateSnapshotsOutput{Snapshots: out}, nil
}

func (f *fakeEC2) DeleteSnapshot(_ context.Context, in *ec2.DeleteSnapshotInput, _ ...func(*ec2.Options)) (*ec2.DeleteSnapshotOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.snaps[*in.SnapshotId]; !ok {
		return nil, apiErr{"InvalidSnapshot.NotFound"}
	}
	delete(f.snaps, *in.SnapshotId)
	return &ec2.DeleteSnapshotOutput{}, nil
}

func (f *fakeEC2) CreateReplaceRootVolumeTask(_ context.Context, in *ec2.CreateReplaceRootVolumeTaskInput, _ ...func(*ec2.Options)) (*ec2.CreateReplaceRootVolumeTaskOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.instances[*in.InstanceId].State.Name != types.InstanceStateNameRunning {
		return nil, apiErr{"IncorrectInstanceState"}
	}
	f.calls = append(f.calls, "ReplaceRoot")
	f.rootSwaps = append(f.rootSwaps, *in.SnapshotId)
	id := f.id("replacevol")
	f.tasks[id] = 0
	return &ec2.CreateReplaceRootVolumeTaskOutput{ReplaceRootVolumeTask: &types.ReplaceRootVolumeTask{ReplaceRootVolumeTaskId: awssdk.String(id)}}, nil
}

func (f *fakeEC2) DescribeReplaceRootVolumeTasks(_ context.Context, in *ec2.DescribeReplaceRootVolumeTasksInput, _ ...func(*ec2.Options)) (*ec2.DescribeReplaceRootVolumeTasksOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := in.ReplaceRootVolumeTaskIds[0]
	st := types.ReplaceRootVolumeTaskStateInProgress
	if f.tasks[id] > 0 {
		st = types.ReplaceRootVolumeTaskStateSucceeded
	}
	f.tasks[id]++
	return &ec2.DescribeReplaceRootVolumeTasksOutput{ReplaceRootVolumeTasks: []types.ReplaceRootVolumeTask{{ReplaceRootVolumeTaskId: &id, TaskState: st}}}, nil
}

func (f *fakeEC2) CreateVolume(_ context.Context, in *ec2.CreateVolumeInput, _ ...func(*ec2.Options)) (*ec2.CreateVolumeOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "CreateVolume")
	if in.VolumeType == types.VolumeTypeGp3 && in.Iops == nil {
		return nil, errors.New("type not copied")
	}
	id := f.id("vol")
	f.volumes[id] = &types.Volume{VolumeId: &id, State: types.VolumeStateAvailable, SnapshotId: in.SnapshotId}
	return &ec2.CreateVolumeOutput{VolumeId: &id}, nil
}

func (f *fakeEC2) AttachVolume(_ context.Context, in *ec2.AttachVolumeInput, _ ...func(*ec2.Options)) (*ec2.AttachVolumeOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "Attach")
	inst := f.instances[*in.InstanceId]
	for i, m := range inst.BlockDeviceMappings {
		if *m.DeviceName == *in.Device {
			if m.Ebs != nil {
				return nil, apiErr{"InvalidParameterValue"} // device busy
			}
			inst.BlockDeviceMappings[i].Ebs = &types.EbsInstanceBlockDevice{VolumeId: in.VolumeId}
		}
	}
	f.volumes[*in.VolumeId].State = types.VolumeStateInUse
	return &ec2.AttachVolumeOutput{}, nil
}

func (f *fakeEC2) DetachVolume(_ context.Context, in *ec2.DetachVolumeInput, _ ...func(*ec2.Options)) (*ec2.DetachVolumeOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "Detach")
	inst := f.instances[*in.InstanceId]
	if inst.State.Name != types.InstanceStateNameStopped {
		return nil, apiErr{"IncorrectState"}
	}
	for i, m := range inst.BlockDeviceMappings {
		if m.Ebs != nil && *m.Ebs.VolumeId == *in.VolumeId {
			inst.BlockDeviceMappings[i].Ebs = nil
		}
	}
	f.volumes[*in.VolumeId].State = types.VolumeStateAvailable
	return &ec2.DetachVolumeOutput{}, nil
}

func (f *fakeEC2) DeleteVolume(_ context.Context, in *ec2.DeleteVolumeInput, _ ...func(*ec2.Options)) (*ec2.DeleteVolumeOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.volumes, *in.VolumeId)
	return &ec2.DeleteVolumeOutput{}, nil
}

func (f *fakeEC2) setState(ids []string, s types.InstanceStateName, call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	for _, id := range ids {
		f.instances[id].State.Name = s
	}
}

func (f *fakeEC2) StopInstances(_ context.Context, in *ec2.StopInstancesInput, _ ...func(*ec2.Options)) (*ec2.StopInstancesOutput, error) {
	f.setState(in.InstanceIds, types.InstanceStateNameStopped, "Stop")
	return &ec2.StopInstancesOutput{}, nil
}

func (f *fakeEC2) StartInstances(_ context.Context, in *ec2.StartInstancesInput, _ ...func(*ec2.Options)) (*ec2.StartInstancesOutput, error) {
	f.setState(in.InstanceIds, types.InstanceStateNameRunning, "Start")
	return &ec2.StartInstancesOutput{}, nil
}

func newProvider(t *testing.T, f *fakeEC2, settings Settings) *Provider {
	raw, _ := json.Marshal(settings)
	p, err := New(snapshot.ProviderConfig{Kind: snapshot.KindAWS, Settings: raw}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ap := p.(*Provider)
	ap.pollInterval = time.Millisecond
	ap.clientFor = func(context.Context, string) (EC2API, error) { return f, nil }
	return ap
}

func TestLocate(t *testing.T) {
	ctx := context.Background()
	p := newProvider(t, newFake(), Settings{Region: "us-east-1"})
	for tg, want := range map[snapshot.Target]string{
		{VMID: "i-db"}:                        "i-db",
		{Address: "10.0.0.1"}:                 "i-web",
		{Address: "ip-10-0-0-2.ec2.internal"}: "i-db",
		{Hostname: "web1.corp", Address: "x"}: "i-web",
		{VMName: "db1", Address: "10.0.0.1"}:  "i-db",
	} {
		ref, err := p.Locate(ctx, tg)
		if err != nil || ref.ID != want || ref.Region != "us-east-1" {
			t.Errorf("locate %+v: %v %+v", tg, err, ref)
		}
	}
	if _, err := p.Locate(ctx, snapshot.Target{VMID: "i-nope"}); !errors.Is(err, snapshot.ErrVMNotFound) {
		t.Errorf("missing: %v", err)
	}
}

func TestSnapshotRevertDelete(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	p := newProvider(t, f, Settings{Region: "us-east-1"})
	ref, _ := p.Locate(ctx, snapshot.Target{Address: "10.0.0.1"})
	snap, err := p.Snapshot(ctx, ref, "pw-1-web1", snapshot.Options{Tags: map[string]string{"patchwright:snapshot-id": "1"}})
	if err != nil || len(snap.Disks) != 2 {
		t.Fatalf("snapshot: %v %+v", err, snap)
	}
	var root, data snapshot.DiskSnapshot
	for _, d := range snap.Disks {
		if d.Root {
			root = d
		} else {
			data = d
		}
	}
	if root.Device != "/dev/xvda" || data.Device != "/dev/sdf" || snap.ID != root.SnapshotID {
		t.Fatalf("disks: %+v", snap.Disks)
	}

	if err := p.Revert(ctx, snap); err != nil {
		t.Fatalf("revert: %v", err)
	}
	want := []string{"CreateSnapshots", "Stop", "CreateVolume", "Detach", "Attach", "Start", "ReplaceRoot"}
	if !slices.Equal(f.calls, want) {
		t.Fatalf("calls %v, want %v", f.calls, want)
	}
	if f.rootSwaps[0] != root.SnapshotID {
		t.Fatal("wrong root snapshot")
	}
	inst := f.instances["i-web"]
	newVol := *inst.BlockDeviceMappings[1].Ebs.VolumeId
	if newVol == data.DiskID || *f.volumes[newVol].SnapshotId != data.SnapshotID {
		t.Fatalf("data volume not swapped: %s", newVol)
	}
	if _, kept := f.volumes[data.DiskID]; !kept {
		t.Fatal("old volume deleted without delete_replaced_volumes")
	}

	if err := p.Delete(ctx, snap); err != nil || len(f.snaps) != 0 {
		t.Fatalf("delete: %v %d", err, len(f.snaps))
	}
	if err := p.Delete(ctx, snap); err != nil {
		t.Fatalf("idempotent delete: %v", err)
	}
}

func TestRevertRootOnlyStartsStoppedInstance(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	p := newProvider(t, f, Settings{Region: "us-east-1", SkipDataVolumes: true})
	ref, _ := p.Locate(ctx, snapshot.Target{VMID: "i-web"})
	snap, _ := p.Snapshot(ctx, ref, "x", snapshot.Options{})
	f.instances["i-web"].State.Name = types.InstanceStateNameStopped
	if err := p.Revert(ctx, snap); err != nil {
		t.Fatalf("revert: %v", err)
	}
	if !slices.Equal(f.calls, []string{"CreateSnapshots", "Start", "ReplaceRoot"}) {
		t.Fatalf("calls: %v", f.calls)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(snapshot.ProviderConfig{Settings: []byte(`{}`)}, nil); err == nil {
		t.Fatal("region required")
	}
	if _, err := New(snapshot.ProviderConfig{Settings: []byte(`{"region":"x"}`)}, []byte(`{"access_key_id":"A"}`)); err == nil {
		t.Fatal("half a key accepted")
	}
}
