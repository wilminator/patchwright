// Package aws snapshots EC2 instances with EBS snapshots (aws-sdk-go-v2).
//
// Snapshot: one CreateSnapshots call snapshots every EBS volume attached
// to the instance at the same instant (crash-consistent across volumes).
// The call returns as soon as the point in time is captured; the data
// keeps uploading to S3 in the background ("pending"), which is fine for
// patching — we only need "completed" if we revert.
//
// Revert is not one API call on EC2:
//
//  1. Wait until every snapshot is "completed".
//  2. Data (non-root) volumes, unless settings.skip_data_volumes: stop the
//     instance, create a new volume from each snapshot in the instance's
//     AZ with the original volume's type/IOPS/throughput, detach the old
//     volume, attach the new one on the same device name, start the
//     instance. Old volumes are kept (or deleted with
//     delete_replaced_volumes) so nothing is lost if the revert itself
//     was a mistake. Note: the new attachments have DeleteOnTermination
//     false.
//  3. Root volume: CreateReplaceRootVolumeTask from the root snapshot. EC2
//     swaps the root volume and reboots the instance; we poll the task to
//     "succeeded". The instance keeps its id, IPs, ENIs and instance-store.
//
// Expect several minutes: snapshot completion, a stop/start cycle when
// there are data volumes, and a reboot for the root swap.
//
// Settings JSON:
//
//	{"region": "us-east-1",             // default region; Target.Region overrides
//	 "endpoint": "",                    // custom endpoint (LocalStack, VPC endpoint)
//	 "skip_data_volumes": false,        // revert the root volume only
//	 "delete_replaced_volumes": false}  // delete old volumes after a revert
//
// Secret JSON (optional): {"access_key_id": "...", "secret_access_key":
// "...", "session_token": ""}. Leave the secret empty to use the default
// credential chain (instance role / IRSA / env), which is preferred.
//
// IAM: ec2:DescribeInstances, DescribeVolumes, DescribeSnapshots,
// CreateSnapshots, CreateTags, DeleteSnapshot, CreateReplaceRootVolumeTask,
// DescribeReplaceRootVolumeTasks, and for data volumes CreateVolume,
// AttachVolume, DetachVolume, StopInstances, StartInstances (DeleteVolume
// with delete_replaced_volumes).
package aws

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	"github.com/wilminator/patchwright/internal/snapshot"
)

func init() { snapshot.Register(snapshot.KindAWS, New) }

// Settings is the provider's settings JSON.
type Settings struct {
	Region                string `json:"region"`
	Endpoint              string `json:"endpoint,omitempty"`
	SkipDataVolumes       bool   `json:"skip_data_volumes,omitempty"`
	DeleteReplacedVolumes bool   `json:"delete_replaced_volumes,omitempty"`
}

// Secret is the provider's optional secret JSON.
type Secret struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
}

// EC2API is the slice of *ec2.Client this provider uses. Wrapping the SDK
// in an interface lets tests use an in-memory fake instead of AWS.
type EC2API interface {
	DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	DescribeVolumes(context.Context, *ec2.DescribeVolumesInput, ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error)
	DescribeSnapshots(context.Context, *ec2.DescribeSnapshotsInput, ...func(*ec2.Options)) (*ec2.DescribeSnapshotsOutput, error)
	CreateSnapshots(context.Context, *ec2.CreateSnapshotsInput, ...func(*ec2.Options)) (*ec2.CreateSnapshotsOutput, error)
	DeleteSnapshot(context.Context, *ec2.DeleteSnapshotInput, ...func(*ec2.Options)) (*ec2.DeleteSnapshotOutput, error)
	CreateReplaceRootVolumeTask(context.Context, *ec2.CreateReplaceRootVolumeTaskInput, ...func(*ec2.Options)) (*ec2.CreateReplaceRootVolumeTaskOutput, error)
	DescribeReplaceRootVolumeTasks(context.Context, *ec2.DescribeReplaceRootVolumeTasksInput, ...func(*ec2.Options)) (*ec2.DescribeReplaceRootVolumeTasksOutput, error)
	CreateVolume(context.Context, *ec2.CreateVolumeInput, ...func(*ec2.Options)) (*ec2.CreateVolumeOutput, error)
	AttachVolume(context.Context, *ec2.AttachVolumeInput, ...func(*ec2.Options)) (*ec2.AttachVolumeOutput, error)
	DetachVolume(context.Context, *ec2.DetachVolumeInput, ...func(*ec2.Options)) (*ec2.DetachVolumeOutput, error)
	DeleteVolume(context.Context, *ec2.DeleteVolumeInput, ...func(*ec2.Options)) (*ec2.DeleteVolumeOutput, error)
	StopInstances(context.Context, *ec2.StopInstancesInput, ...func(*ec2.Options)) (*ec2.StopInstancesOutput, error)
	StartInstances(context.Context, *ec2.StartInstancesInput, ...func(*ec2.Options)) (*ec2.StartInstancesOutput, error)
}

var _ EC2API = (*ec2.Client)(nil)

// Provider implements snapshot.Provider for EC2.
type Provider struct {
	settings     Settings
	secret       Secret
	pollInterval time.Duration
	// clientFor returns a client for a region. Replaced in tests.
	clientFor func(ctx context.Context, region string) (EC2API, error)

	mu      sync.Mutex
	clients map[string]EC2API
}

// New validates the config and returns a Provider. Clients are created
// lazily per region because one AWS provider can cover instances in
// several regions (Target.Region).
func New(cfg snapshot.ProviderConfig, secret []byte) (snapshot.Provider, error) {
	var s Settings
	if err := snapshot.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	var sec Secret
	if err := snapshot.DecodeSecret(secret, &sec); err != nil {
		return nil, err
	}
	if s.Region == "" {
		return nil, errors.New("aws: settings.region is required")
	}
	if (sec.AccessKeyID == "") != (sec.SecretAccessKey == "") {
		return nil, errors.New("aws: secret needs both access_key_id and secret_access_key (or neither for the default chain)")
	}
	p := &Provider{settings: s, secret: sec, pollInterval: 5 * time.Second, clients: map[string]EC2API{}}
	p.clientFor = p.sdkClient
	return p, nil
}

func (p *Provider) Kind() string { return snapshot.KindAWS }

func (p *Provider) sdkClient(ctx context.Context, region string) (EC2API, error) {
	opts := []func(*config.LoadOptions) error{config.WithRegion(region)}
	if p.secret.AccessKeyID != "" {
		opts = append(opts, config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(p.secret.AccessKeyID, p.secret.SecretAccessKey, p.secret.SessionToken)))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("aws: load config: %w", err)
	}
	return ec2.NewFromConfig(cfg, func(o *ec2.Options) {
		if p.settings.Endpoint != "" {
			o.BaseEndpoint = awssdk.String(p.settings.Endpoint)
		}
	}), nil
}

func (p *Provider) client(ctx context.Context, region string) (EC2API, error) {
	if region == "" {
		region = p.settings.Region
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.clients[region]; ok {
		return c, nil
	}
	c, err := p.clientFor(ctx, region)
	if err != nil {
		return nil, err
	}
	p.clients[region] = c
	return c, nil
}

func errCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

// Test makes a cheap authenticated read call.
func (p *Provider) Test(ctx context.Context) error {
	c, err := p.client(ctx, "")
	if err != nil {
		return err
	}
	_, err = c.DescribeInstances(ctx, &ec2.DescribeInstancesInput{MaxResults: awssdk.Int32(5)})
	return err
}

var liveStates = types.Filter{Name: awssdk.String("instance-state-name"), Values: []string{"pending", "running", "stopping", "stopped"}}

func (p *Provider) describe(ctx context.Context, c EC2API, in *ec2.DescribeInstancesInput) ([]types.Instance, error) {
	var out []types.Instance
	for {
		res, err := c.DescribeInstances(ctx, in)
		if err != nil {
			if strings.HasPrefix(errCode(err), "InvalidInstanceID") {
				return nil, nil
			}
			return nil, err
		}
		for _, r := range res.Reservations {
			out = append(out, r.Instances...)
		}
		if res.NextToken == nil || *res.NextToken == "" {
			return out, nil
		}
		in.NextToken = res.NextToken
	}
}

func filterBy(name string, values ...string) *ec2.DescribeInstancesInput {
	return &ec2.DescribeInstancesInput{Filters: []types.Filter{liveStates, {Name: awssdk.String(name), Values: values}}}
}

// Locate: explicit instance id; else Name tag (VMName); else private IP,
// then public IP; else private DNS name, then Name tag = hostname.
func (p *Provider) Locate(ctx context.Context, t snapshot.Target) (snapshot.VMRef, error) {
	c, err := p.client(ctx, t.Region)
	if err != nil {
		return snapshot.VMRef{}, err
	}
	var queries []*ec2.DescribeInstancesInput
	switch {
	case t.VMID != "":
		queries = append(queries, &ec2.DescribeInstancesInput{InstanceIds: []string{t.VMID}})
	case t.VMName != "":
		queries = append(queries, filterBy("tag:Name", t.VMName))
	default:
		if ip := net.ParseIP(t.Address); ip != nil {
			queries = append(queries, filterBy("private-ip-address", t.Address), filterBy("ip-address", t.Address))
		} else if t.Address != "" {
			queries = append(queries, filterBy("private-dns-name", t.Address))
		}
		var names []string
		for _, n := range []string{t.Hostname, t.Address} {
			if n != "" && net.ParseIP(n) == nil {
				names = append(names, n)
				if short, _, ok := strings.Cut(n, "."); ok {
					names = append(names, short)
				}
			}
		}
		if len(names) > 0 {
			queries = append(queries, filterBy("tag:Name", names...))
		}
	}
	for _, q := range queries {
		found, err := p.describe(ctx, c, q)
		if err != nil {
			return snapshot.VMRef{}, err
		}
		switch len(found) {
		case 0:
			continue
		case 1:
			return p.ref(found[0], t.Region), nil
		default:
			ids := make([]string, len(found))
			for i, in := range found {
				ids[i] = awssdk.ToString(in.InstanceId)
			}
			return snapshot.VMRef{}, fmt.Errorf("aws: %w: %s", snapshot.ErrAmbiguous, strings.Join(ids, ", "))
		}
	}
	return snapshot.VMRef{}, fmt.Errorf("aws: %w for server %q (%s)", snapshot.ErrVMNotFound, t.Hostname, t.Address)
}

func (p *Provider) ref(in types.Instance, region string) snapshot.VMRef {
	if region == "" {
		region = p.settings.Region
	}
	r := snapshot.VMRef{Kind: snapshot.KindAWS, ID: awssdk.ToString(in.InstanceId), Region: region}
	for _, tag := range in.Tags {
		if awssdk.ToString(tag.Key) == "Name" {
			r.Name = awssdk.ToString(tag.Value)
		}
	}
	return r
}

func (p *Provider) instance(ctx context.Context, c EC2API, id string) (types.Instance, error) {
	found, err := p.describe(ctx, c, &ec2.DescribeInstancesInput{InstanceIds: []string{id}})
	if err != nil {
		return types.Instance{}, err
	}
	if len(found) != 1 {
		return types.Instance{}, fmt.Errorf("aws: %w: instance %s", snapshot.ErrVMNotFound, id)
	}
	return found[0], nil
}

// Snapshot snapshots all attached EBS volumes in one multi-volume call.
func (p *Provider) Snapshot(ctx context.Context, vm snapshot.VMRef, name string, opts snapshot.Options) (snapshot.SnapshotRef, error) {
	out := snapshot.SnapshotRef{Kind: snapshot.KindAWS, VM: vm, Name: name, Extra: map[string]string{}}
	c, err := p.client(ctx, vm.Region)
	if err != nil {
		return out, err
	}
	in, err := p.instance(ctx, c, vm.ID)
	if err != nil {
		return out, err
	}
	devices := map[string]string{} // volume id -> device name
	for _, m := range in.BlockDeviceMappings {
		if m.Ebs != nil {
			devices[awssdk.ToString(m.Ebs.VolumeId)] = awssdk.ToString(m.DeviceName)
		}
	}
	root := awssdk.ToString(in.RootDeviceName)
	if in.Placement != nil {
		out.Extra["availability_zone"] = awssdk.ToString(in.Placement.AvailabilityZone)
	}
	tags := []types.Tag{{Key: awssdk.String("Name"), Value: awssdk.String(name)}, {Key: awssdk.String("patchwright:managed"), Value: awssdk.String("true")}}
	for k, v := range opts.Tags {
		tags = append(tags, types.Tag{Key: awssdk.String(k), Value: awssdk.String(v)})
	}
	res, err := c.CreateSnapshots(ctx, &ec2.CreateSnapshotsInput{
		InstanceSpecification: &types.InstanceSpecification{InstanceId: awssdk.String(vm.ID), ExcludeBootVolume: awssdk.Bool(false)},
		Description:           awssdk.String(truncate(opts.Description, 255)),
		TagSpecifications:     []types.TagSpecification{{ResourceType: types.ResourceTypeSnapshot, Tags: tags}},
	})
	if err != nil {
		return out, fmt.Errorf("aws: create snapshots: %w", err)
	}
	for _, s := range res.Snapshots {
		vol := awssdk.ToString(s.VolumeId)
		d := snapshot.DiskSnapshot{DiskID: vol, SnapshotID: awssdk.ToString(s.SnapshotId), Device: devices[vol]}
		d.Root = d.Device != "" && d.Device == root
		if d.Root {
			out.ID = d.SnapshotID
		}
		out.Disks = append(out.Disks, d)
	}
	if out.ID == "" && len(out.Disks) > 0 {
		out.ID = out.Disks[0].SnapshotID
	}
	if len(out.Disks) == 0 {
		return out, errors.New("aws: instance has no EBS volumes to snapshot")
	}
	out.CreatedAt = time.Now().UTC()
	return out, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// waitSnapshots waits until every snapshot is completed.
func (p *Provider) waitSnapshots(ctx context.Context, c EC2API, ids []string) error {
	return snapshot.Poll(ctx, p.pollInterval, func(ctx context.Context) (bool, error) {
		res, err := c.DescribeSnapshots(ctx, &ec2.DescribeSnapshotsInput{SnapshotIds: ids})
		if err != nil {
			return false, err
		}
		done := 0
		for _, s := range res.Snapshots {
			switch s.State {
			case types.SnapshotStateCompleted:
				done++
			case types.SnapshotStateError:
				return false, fmt.Errorf("aws: snapshot %s is in error state: %s", awssdk.ToString(s.SnapshotId), awssdk.ToString(s.StateMessage))
			}
		}
		return done == len(ids), nil
	})
}

func (p *Provider) waitInstance(ctx context.Context, c EC2API, id string, want types.InstanceStateName) error {
	return snapshot.Poll(ctx, p.pollInterval, func(ctx context.Context) (bool, error) {
		in, err := p.instance(ctx, c, id)
		if err != nil {
			return false, err
		}
		return in.State != nil && in.State.Name == want, nil
	})
}

func (p *Provider) waitVolume(ctx context.Context, c EC2API, id string, want types.VolumeState) error {
	return snapshot.Poll(ctx, p.pollInterval, func(ctx context.Context) (bool, error) {
		res, err := c.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{VolumeIds: []string{id}})
		if err != nil {
			return false, err
		}
		if len(res.Volumes) == 0 {
			return false, fmt.Errorf("aws: volume %s disappeared", id)
		}
		if res.Volumes[0].State == types.VolumeStateError {
			return false, fmt.Errorf("aws: volume %s is in error state", id)
		}
		return res.Volumes[0].State == want, nil
	})
}

// Revert follows the procedure in the package comment.
func (p *Provider) Revert(ctx context.Context, s snapshot.SnapshotRef) error {
	c, err := p.client(ctx, s.VM.Region)
	if err != nil {
		return err
	}
	ids := make([]string, len(s.Disks))
	var root *snapshot.DiskSnapshot
	var data []snapshot.DiskSnapshot
	for i, d := range s.Disks {
		ids[i] = d.SnapshotID
		if d.Root {
			root = &s.Disks[i]
		} else if !p.settings.SkipDataVolumes {
			data = append(data, d)
		}
	}
	if err := p.waitSnapshots(ctx, c, ids); err != nil {
		return err
	}
	in, err := p.instance(ctx, c, s.VM.ID)
	if err != nil {
		return err
	}
	if len(data) > 0 {
		if err := p.swapDataVolumes(ctx, c, in, data); err != nil {
			return err
		}
	} else if in.State != nil && in.State.Name != types.InstanceStateNameRunning {
		// Replace-root-volume needs a running instance.
		if _, err := c.StartInstances(ctx, &ec2.StartInstancesInput{InstanceIds: []string{s.VM.ID}}); err != nil {
			return fmt.Errorf("aws: start instance: %w", err)
		}
		if err := p.waitInstance(ctx, c, s.VM.ID, types.InstanceStateNameRunning); err != nil {
			return err
		}
	}
	if root == nil {
		return nil
	}
	task, err := c.CreateReplaceRootVolumeTask(ctx, &ec2.CreateReplaceRootVolumeTaskInput{
		InstanceId:               awssdk.String(s.VM.ID),
		SnapshotId:               awssdk.String(root.SnapshotID),
		DeleteReplacedRootVolume: awssdk.Bool(p.settings.DeleteReplacedVolumes),
	})
	if err != nil {
		return fmt.Errorf("aws: replace root volume: %w", err)
	}
	taskID := awssdk.ToString(task.ReplaceRootVolumeTask.ReplaceRootVolumeTaskId)
	return snapshot.Poll(ctx, p.pollInterval, func(ctx context.Context) (bool, error) {
		res, err := c.DescribeReplaceRootVolumeTasks(ctx, &ec2.DescribeReplaceRootVolumeTasksInput{ReplaceRootVolumeTaskIds: []string{taskID}})
		if err != nil {
			return false, err
		}
		if len(res.ReplaceRootVolumeTasks) == 0 {
			return false, nil
		}
		switch st := res.ReplaceRootVolumeTasks[0].TaskState; st {
		case types.ReplaceRootVolumeTaskStateSucceeded:
			return true, nil
		case types.ReplaceRootVolumeTaskStateFailed, types.ReplaceRootVolumeTaskStateFailedDetached:
			return false, fmt.Errorf("aws: replace root volume task %s %s", taskID, st)
		}
		return false, nil
	})
}

// swapDataVolumes replaces each data volume with a new one built from its
// snapshot while the instance is stopped, then starts the instance.
func (p *Provider) swapDataVolumes(ctx context.Context, c EC2API, in types.Instance, data []snapshot.DiskSnapshot) error {
	id := awssdk.ToString(in.InstanceId)
	az := ""
	if in.Placement != nil {
		az = awssdk.ToString(in.Placement.AvailabilityZone)
	}
	if in.State == nil || in.State.Name != types.InstanceStateNameStopped {
		if _, err := c.StopInstances(ctx, &ec2.StopInstancesInput{InstanceIds: []string{id}}); err != nil {
			return fmt.Errorf("aws: stop instance: %w", err)
		}
		if err := p.waitInstance(ctx, c, id, types.InstanceStateNameStopped); err != nil {
			return err
		}
	}
	for _, d := range data {
		vols, err := c.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{VolumeIds: []string{d.DiskID}})
		if err != nil {
			return fmt.Errorf("aws: describe volume %s: %w", d.DiskID, err)
		}
		create := &ec2.CreateVolumeInput{
			SnapshotId:       awssdk.String(d.SnapshotID),
			AvailabilityZone: awssdk.String(az),
			TagSpecifications: []types.TagSpecification{{ResourceType: types.ResourceTypeVolume, Tags: []types.Tag{
				{Key: awssdk.String("patchwright:restored-from"), Value: awssdk.String(d.SnapshotID)},
			}}},
		}
		if len(vols.Volumes) == 1 {
			old := vols.Volumes[0]
			create.VolumeType, create.Iops, create.Throughput = old.VolumeType, old.Iops, old.Throughput
			if old.VolumeType != types.VolumeTypeIo1 && old.VolumeType != types.VolumeTypeIo2 && old.VolumeType != types.VolumeTypeGp3 {
				create.Iops = nil // only valid for io1/io2/gp3
			}
			if old.VolumeType != types.VolumeTypeGp3 {
				create.Throughput = nil
			}
		}
		nv, err := c.CreateVolume(ctx, create)
		if err != nil {
			return fmt.Errorf("aws: create volume from %s: %w", d.SnapshotID, err)
		}
		newID := awssdk.ToString(nv.VolumeId)
		if err := p.waitVolume(ctx, c, newID, types.VolumeStateAvailable); err != nil {
			return err
		}
		if _, err := c.DetachVolume(ctx, &ec2.DetachVolumeInput{VolumeId: awssdk.String(d.DiskID), InstanceId: awssdk.String(id)}); err != nil &&
			errCode(err) != "IncorrectState" {
			return fmt.Errorf("aws: detach %s: %w", d.DiskID, err)
		}
		if err := p.waitVolume(ctx, c, d.DiskID, types.VolumeStateAvailable); err != nil {
			return err
		}
		if _, err := c.AttachVolume(ctx, &ec2.AttachVolumeInput{VolumeId: awssdk.String(newID), InstanceId: awssdk.String(id), Device: awssdk.String(d.Device)}); err != nil {
			return fmt.Errorf("aws: attach %s as %s: %w", newID, d.Device, err)
		}
		if err := p.waitVolume(ctx, c, newID, types.VolumeStateInUse); err != nil {
			return err
		}
		if p.settings.DeleteReplacedVolumes {
			if _, err := c.DeleteVolume(ctx, &ec2.DeleteVolumeInput{VolumeId: awssdk.String(d.DiskID)}); err != nil {
				return fmt.Errorf("aws: delete replaced volume %s: %w", d.DiskID, err)
			}
		}
	}
	if _, err := c.StartInstances(ctx, &ec2.StartInstancesInput{InstanceIds: []string{id}}); err != nil {
		return fmt.Errorf("aws: start instance: %w", err)
	}
	return p.waitInstance(ctx, c, id, types.InstanceStateNameRunning)
}

// Delete deletes every EBS snapshot in the set; missing ones are skipped.
func (p *Provider) Delete(ctx context.Context, s snapshot.SnapshotRef) error {
	c, err := p.client(ctx, s.VM.Region)
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range s.Disks {
		_, err := c.DeleteSnapshot(ctx, &ec2.DeleteSnapshotInput{SnapshotId: awssdk.String(d.SnapshotID)})
		if err != nil && errCode(err) != "InvalidSnapshot.NotFound" {
			errs = append(errs, fmt.Errorf("aws: delete %s: %w", d.SnapshotID, err))
		}
	}
	return errors.Join(errs...)
}
