package discovery

import (
	"context"
	_ "embed"
	"fmt"

	"gopkg.in/yaml.v3"
)

//go:embed builtins.yaml
var builtinsYAML []byte

type builtinMethod struct {
	Kind  string `yaml:"kind"`
	Arg   string `yaml:"arg"`
	Regex string `yaml:"regex"`
}

type builtinDef struct {
	Key         string          `yaml:"key"`
	Name        string          `yaml:"name"`
	OSFamily    string          `yaml:"os_family"`
	Category    string          `yaml:"category"`
	Description string          `yaml:"description"`
	Patterns    []string        `yaml:"patterns"`
	CPEs        []string        `yaml:"cpes"`
	Methods     []builtinMethod `yaml:"version_methods"`
	Disabled    bool            `yaml:"disabled"`
}

// Builtins parses the embedded definitions and validates each one with the
// rules admin-created definitions get.
func Builtins() ([]Definition, error) {
	var in []builtinDef
	if err := yaml.Unmarshal(builtinsYAML, &in); err != nil {
		return nil, fmt.Errorf("builtins.yaml: %w", err)
	}
	out := make([]Definition, 0, len(in))
	seen := map[string]bool{}
	for _, b := range in {
		d := Definition{Key: b.Key, Name: b.Name, BuiltIn: true, Enabled: !b.Disabled,
			OSFamily: b.OSFamily, Category: b.Category, Description: b.Description, Patterns: b.Patterns, CPEs: b.CPEs}
		for _, m := range b.Methods {
			d.VersionMethods = append(d.VersionMethods, VersionMethod(m))
		}
		if err := ValidateDefinition(d); err != nil {
			return nil, fmt.Errorf("builtins.yaml %s: %w", b.Key, err)
		}
		if seen[b.Key] {
			return nil, fmt.Errorf("builtins.yaml: duplicate key %s", b.Key)
		}
		seen[b.Key] = true
		out = append(out, d)
	}
	return out, nil
}

// SeedBuiltins inserts or refreshes the built-in definitions; idempotent.
func (s *Store) SeedBuiltins(ctx context.Context) error {
	defs, err := Builtins()
	if err != nil {
		return err
	}
	for _, d := range defs {
		if err := s.UpsertBuiltin(ctx, d); err != nil {
			return fmt.Errorf("seed %s: %w", d.Key, err)
		}
	}
	return nil
}
