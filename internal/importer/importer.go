// Package importer brings existing machines into Patchwright from places
// that already know about them: a CSV file, Active Directory, or a cloud /
// hypervisor inventory (AWS EC2, Azure, VMware vSphere, Nutanix AHV).
// See docs/importing-servers.md for the user guide.
//
// Every source goes through the same pipeline, so the rules for "is this
// machine already managed?" live in one place:
//
//  1. A Source enumerates Candidates: plain facts about each machine (name,
//     address, OS hint, the source's own id for it, suggested transports,
//     group and tags). Sources never touch the database.
//  2. Diff compares the candidates with the servers already in Patchwright
//     and labels each one new / update / unchanged / conflict / invalid.
//     This is the "preview" the admin reviews.
//  3. Apply creates or updates only the candidates the admin selected, and
//     records a link (origin + external id -> server) so the next run can
//     recognise the same machine even if its IP or name changed.
//
// Two rules keep imports safe to re-run:
//
//   - Idempotency: applying the same candidates twice changes nothing the
//     second time, because the link (or address/name) now matches and the
//     diff says "unchanged".
//   - Nothing is ever deleted automatically. A machine that disappeared
//     from the source is reported as "missing" so a human decides; the
//     source may just have been filtered differently, or the API may have
//     had a bad day.
//
// Subpackages implement the sources and register them with Register, the
// same pattern internal/snapshot uses, so this package does not import
// every vendor SDK. Import internal/importer/all to get every kind.
package importer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/wilminator/patchwright/internal/model"
	"github.com/wilminator/patchwright/internal/snapshot"
)

// Source kinds stored in import_sources.kind. Cloud kinds deliberately use
// the same strings as snapshot provider kinds, because a cloud source
// borrows a snapshot provider's endpoint and credentials.
const (
	KindAD      = "ad"
	KindAWS     = snapshot.KindAWS
	KindAzure   = snapshot.KindAzure
	KindVMware  = snapshot.KindVMware
	KindNutanix = snapshot.KindNutanix
	// KindHyperV matches the "hyperv" snapshot provider kind (defined in
	// internal/snapshot/hyperv, which this package does not import).
	KindHyperV = "hyperv"
	// KindKVM and KindTrueNAS match the "kvm" and "truenas" snapshot
	// provider kinds (internal/snapshot/kvm, internal/snapshot/truenas).
	KindKVM     = "kvm"
	KindTrueNAS = "truenas"
	// OriginCSV marks candidates from an uploaded CSV. CSV is not a saved
	// source kind: a file is uploaded, previewed and applied once.
	OriginCSV = "csv"
)

// ErrUnknownKind means no source is registered for a kind (usually the
// binary forgot to import internal/importer/all).
var ErrUnknownKind = errors.New("unknown import source kind")

// Candidate is one machine a source found. Only Name or Address plus
// Origin and SourceID are required; every other field is a hint.
type Candidate struct {
	// Key identifies the candidate within one preview so the client can
	// say "apply these". It equals SourceID when there is one.
	Key string `json:"key"`
	// Origin is the kind of system that reported the machine ("csv",
	// "ad", "aws", ...). Together with SourceID it is the stable identity
	// stored in import_links.
	Origin string `json:"origin"`
	// SourceID is the source's own id for the machine: AD objectGUID, EC2
	// instance id, Azure resource id, vSphere instance UUID, Nutanix extId.
	// For CSV it is the lower-cased name (a CSV has no better identity).
	SourceID string `json:"source_id"`

	Name       string   `json:"name"`
	Address    string   `json:"address"`
	Port       int      `json:"port,omitempty"`      // CSV only; 0 = transport default
	OSFamily   string   `json:"os_family,omitempty"` // linux | windows | "" (unknown)
	OSName     string   `json:"os_name,omitempty"`   // free text, e.g. "Windows Server 2022 Standard"
	Transports []string `json:"transports,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Groups     []string `json:"groups,omitempty"`     // suggested group names
	Credential string   `json:"credential,omitempty"` // credential name (CSV only)

	// Target is set by cloud sources: the explicit VM ids so a snapshot
	// target can be created without Locate having to guess.
	Target *SnapshotTarget `json:"snapshot_target,omitempty"`

	// Row is the 1-based CSV line number (0 for other sources), so the
	// preview can point at the offending line.
	Row int `json:"row,omitempty"`
	// Errors are validation problems; a candidate with errors is shown as
	// "invalid" and cannot be applied.
	Errors []string `json:"errors,omitempty"`
}

// SnapshotTarget mirrors snapshot.ServerTarget without the server id. It
// is what a cloud source knows about the VM behind a candidate.
type SnapshotTarget struct {
	ProviderID    int64  `json:"provider_id"`
	VMID          string `json:"vm_id,omitempty"`
	VMName        string `json:"vm_name,omitempty"`
	InstanceUUID  string `json:"instance_uuid,omitempty"`
	Region        string `json:"region,omitempty"`
	ResourceGroup string `json:"resource_group,omitempty"`
}

// Source enumerates candidates. Implementations are built per run from a
// SourceConfig and thrown away, like snapshot providers.
type Source interface {
	Enumerate(ctx context.Context) ([]Candidate, error)
}

// Env gives builders access to secrets without handing them the stores
// or the vault: a builder asks for exactly the credential or provider its
// config names, already decrypted.
type Env struct {
	// Credential returns a core credential and its decrypted secret (AD
	// bind account).
	Credential func(ctx context.Context, id int64) (model.Credential, model.Secret, error)
	// Provider returns a snapshot provider config and its decrypted secret
	// (cloud endpoints and keys, configured once under Snapshots).
	Provider func(ctx context.Context, id int64) (snapshot.ProviderConfig, []byte, error)
}

// Builder makes a Source from a saved config. It must validate settings
// and must not contact the remote system: it also runs when an admin
// saves a source, to reject typos early.
type Builder func(ctx context.Context, cfg SourceConfig, env Env) (Source, error)

var (
	regMu    sync.RWMutex
	registry = map[string]Builder{}
)

// Register makes a source kind available. Subpackages call it from init().
func Register(kind string, b Builder) {
	regMu.Lock()
	defer regMu.Unlock()
	registry[kind] = b
}

// Kinds lists the registered kinds, sorted.
func Kinds() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Build makes the Source for cfg using the registered builder.
func Build(ctx context.Context, cfg SourceConfig, env Env) (Source, error) {
	regMu.RLock()
	b, ok := registry[cfg.Kind]
	regMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKind, cfg.Kind)
	}
	return b(ctx, cfg, env)
}

// DecodeSettings unmarshals a source's settings strictly (unknown fields
// are an error) so a misspelt option fails at save time instead of being
// silently ignored.
func DecodeSettings(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	return nil
}

// FinishCandidates fills Key and Origin and drops exact duplicates by
// SourceID that some APIs return when a VM shows up twice (e.g. in two
// AD OUs listed explicitly). Sources call it on their result.
func FinishCandidates(origin string, cs []Candidate) []Candidate {
	seen := map[string]bool{}
	out := make([]Candidate, 0, len(cs))
	for _, c := range cs {
		c.Origin = origin
		if c.Key == "" {
			c.Key = c.SourceID
		}
		if c.SourceID != "" {
			if seen[c.SourceID] {
				continue
			}
			seen[c.SourceID] = true
		}
		out = append(out, c)
	}
	return out
}
