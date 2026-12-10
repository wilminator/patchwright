package catalog

import (
	"context"
	_ "embed"
	"fmt"

	"gopkg.in/yaml.v3"

	"github.com/wilminator/patchwright/internal/model"
)

// builtinsYAML ships inside the binary so a fresh install has useful
// definitions without any network access or admin setup.
//
//go:embed builtins.yaml
var builtinsYAML []byte

// builtinDef is the YAML shape; model.AppDefinition only has JSON tags.
type builtinDef struct {
	Key          string `yaml:"key"`
	Name         string `yaml:"name"`
	OSFamily     string `yaml:"os_family"`
	DetectKind   string `yaml:"detect_kind"`
	DetectTarget string `yaml:"detect_target"`
	VersionRegex string `yaml:"version_regex"`
	LatestKind   string `yaml:"latest_kind"`
	LatestSource string `yaml:"latest_source"`
	LatestExpr   string `yaml:"latest_expr"`
	LatestManual string `yaml:"latest_manual"`
	Disabled     bool   `yaml:"disabled"` // ship disabled (admin can enable)
}

// Builtins parses the embedded definitions and validates each one with the
// same rules the API applies to admin definitions.
func Builtins() ([]model.AppDefinition, error) {
	var defs []builtinDef
	if err := yaml.Unmarshal(builtinsYAML, &defs); err != nil {
		return nil, fmt.Errorf("builtins.yaml: %w", err)
	}
	out := make([]model.AppDefinition, 0, len(defs))
	for _, d := range defs {
		a := model.AppDefinition{
			Key: d.Key, Name: d.Name, BuiltIn: true, Enabled: !d.Disabled, OSFamily: d.OSFamily,
			DetectKind: d.DetectKind, DetectTarget: d.DetectTarget, VersionRegex: d.VersionRegex,
			LatestKind: d.LatestKind, LatestSource: d.LatestSource, LatestExpr: d.LatestExpr,
			LatestManual: d.LatestManual,
		}
		if err := ValidateApp(a); err != nil {
			return nil, fmt.Errorf("builtins.yaml %s: %w", d.Key, err)
		}
		out = append(out, a)
	}
	return out, nil
}

// SeedBuiltins inserts or refreshes the built-in definitions. Call it at
// server start after migrations; it is idempotent.
func (s *Store) SeedBuiltins(ctx context.Context) error {
	defs, err := Builtins()
	if err != nil {
		return err
	}
	for _, a := range defs {
		if err := s.UpsertBuiltin(ctx, a); err != nil {
			return fmt.Errorf("seed %s: %w", a.Key, err)
		}
	}
	return nil
}
