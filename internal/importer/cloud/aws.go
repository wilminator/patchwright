package cloud

import (
	"context"
	"errors"
	"fmt"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/wilminator/patchwright/internal/importer"
	"github.com/wilminator/patchwright/internal/snapshot"
	snapaws "github.com/wilminator/patchwright/internal/snapshot/aws"
)

// AWSSettings is an "aws" import source's settings JSON.
//
//	{"regions": ["us-east-1", "eu-west-1"], // default: the provider's region
//	 "include_stopped": false,             // stopped instances too (running only by default)
//	 "tag_filters": {"Environment": ["prod"], "Patch": []},  // [] = tag present, any value
//	 "address": "private_ip",              // private_ip | private_dns | public_ip | public_dns
//	 "tag_keys": ["Environment"],          // copied as tags "Environment:prod"
//	 "group_tag": "PatchGroup",            // tag whose value suggests a group
//	 "tags": ["aws"]}                      // added to every candidate
//
// IAM: ec2:DescribeInstances only.
type AWSSettings struct {
	Regions        []string            `json:"regions,omitempty"`
	IncludeStopped bool                `json:"include_stopped,omitempty"`
	TagFilters     map[string][]string `json:"tag_filters,omitempty"`
	Address        string              `json:"address,omitempty"`
	TagKeys        []string            `json:"tag_keys,omitempty"`
	GroupTag       string              `json:"group_tag,omitempty"`
	Tags           []string            `json:"tags,omitempty"`
}

// EC2API is the one EC2 call the importer needs.
type EC2API interface {
	DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
}

// AWSSource implements importer.Source for EC2.
type AWSSource struct {
	ProviderID int64
	Settings   AWSSettings
	// ClientFor returns a client for a region. Tests replace it.
	ClientFor func(ctx context.Context, region string) (EC2API, error)
}

func buildAWS(ctx context.Context, cfg importer.SourceConfig, env importer.Env) (importer.Source, error) {
	var s AWSSettings
	if err := importer.DecodeSettings(cfg.Settings, &s); err != nil {
		return nil, err
	}
	var err error
	if s.Address, err = addressMode("aws", s.Address, "private_ip", "private_dns", "public_ip", "public_dns"); err != nil {
		return nil, err
	}
	pc, secret, err := provider(ctx, cfg, env)
	if err != nil {
		return nil, err
	}
	var ps snapaws.Settings
	if err := snapshot.DecodeSettings(pc.Settings, &ps); err != nil {
		return nil, err
	}
	var sec snapaws.Secret
	if err := snapshot.DecodeSecret(secret, &sec); err != nil {
		return nil, err
	}
	if len(s.Regions) == 0 {
		if ps.Region == "" {
			return nil, errors.New("aws: no regions configured")
		}
		s.Regions = []string{ps.Region}
	}
	return &AWSSource{ProviderID: pc.ID, Settings: s, ClientFor: func(ctx context.Context, region string) (EC2API, error) {
		opts := []func(*config.LoadOptions) error{config.WithRegion(region)}
		if sec.AccessKeyID != "" {
			opts = append(opts, config.WithCredentialsProvider(
				credentials.NewStaticCredentialsProvider(sec.AccessKeyID, sec.SecretAccessKey, sec.SessionToken)))
		}
		ac, err := config.LoadDefaultConfig(ctx, opts...)
		if err != nil {
			return nil, fmt.Errorf("aws: load config: %w", err)
		}
		return ec2.NewFromConfig(ac, func(o *ec2.Options) {
			if ps.Endpoint != "" {
				o.BaseEndpoint = awssdk.String(ps.Endpoint)
			}
		}), nil
	}}, nil
}

// filters turns the settings into server-side EC2 filters, so a big
// account returns only what we want.
func (a *AWSSource) filters() []types.Filter {
	states := []string{"running"}
	if a.Settings.IncludeStopped {
		states = append(states, "stopped")
	}
	f := []types.Filter{{Name: awssdk.String("instance-state-name"), Values: states}}
	for k, vals := range a.Settings.TagFilters {
		if len(vals) == 0 {
			f = append(f, types.Filter{Name: awssdk.String("tag-key"), Values: []string{k}})
		} else {
			f = append(f, types.Filter{Name: awssdk.String("tag:" + k), Values: vals})
		}
	}
	return f
}

// Enumerate lists instances in every configured region.
func (a *AWSSource) Enumerate(ctx context.Context) ([]importer.Candidate, error) {
	var out []importer.Candidate
	for _, region := range a.Settings.Regions {
		c, err := a.ClientFor(ctx, region)
		if err != nil {
			return nil, err
		}
		p := ec2.NewDescribeInstancesPaginator(c, &ec2.DescribeInstancesInput{Filters: a.filters(), MaxResults: awssdk.Int32(1000)})
		for p.HasMorePages() {
			page, err := p.NextPage(ctx)
			if err != nil {
				return nil, fmt.Errorf("aws %s: %w", region, err)
			}
			for _, r := range page.Reservations {
				for _, inst := range r.Instances {
					out = append(out, a.Map(region, inst))
				}
			}
		}
	}
	return importer.FinishCandidates(importer.KindAWS, out), nil
}

// Map turns one instance into a candidate.
func (a *AWSSource) Map(region string, inst types.Instance) importer.Candidate {
	tags := map[string]string{}
	for _, t := range inst.Tags {
		tags[awssdk.ToString(t.Key)] = awssdk.ToString(t.Value)
	}
	id := awssdk.ToString(inst.InstanceId)
	name := tags["Name"]
	if name == "" {
		name = id
	}
	c := importer.Candidate{SourceID: id, Name: name, OSName: awssdk.ToString(inst.PlatformDetails)}
	switch a.Settings.Address {
	case "private_dns":
		c.Address = awssdk.ToString(inst.PrivateDnsName)
	case "public_ip":
		c.Address = awssdk.ToString(inst.PublicIpAddress)
	case "public_dns":
		c.Address = awssdk.ToString(inst.PublicDnsName)
	}
	if c.Address == "" {
		c.Address = awssdk.ToString(inst.PrivateIpAddress)
	}
	// Platform is only ever "windows" or empty; empty means Linux/UNIX.
	if inst.Platform == types.PlatformValuesWindows {
		c.OSFamily = "windows"
	} else {
		c.OSFamily = "linux"
	}
	c.Tags = tagsFrom(tags, a.Settings.TagKeys)
	c.Target = &importer.SnapshotTarget{ProviderID: a.ProviderID, VMID: id, VMName: tags["Name"], Region: region}
	return finish(c, a.Settings.Tags, tagValue(tags, a.Settings.GroupTag))
}
