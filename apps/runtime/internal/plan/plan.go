package plan

import (
	"sort"

	"github.com/DoMinhHHung/beebox/apps/runtime/internal/manifest"
)

// Plan is Runtime-internal startup state. It is not a public BeeBox protocol.
type Plan struct {
	ManifestVersion string
	Functions       []Function
}

type Function struct {
	Name                    string
	Kind                    string
	FunctionSpecVersion     string
	CapabilitySpecVersion   string
	Fields                  []manifest.Field
	Verification            *manifest.Verification
	RequiredCapabilities    []string
}

func Build(source *manifest.Manifest) Plan {
	result := Plan{ManifestVersion: source.ManifestVersion}
	result.Functions = make([]Function, 0, len(source.Functions))

	for _, entry := range source.Functions {
		definition := entry.FunctionDefinition
		fields := make([]manifest.Field, len(definition.Fields))
		for index, field := range definition.Fields {
			fields[index] = cloneField(field)
		}
		sort.Slice(fields, func(i, j int) bool {
			return fields[i].Name < fields[j].Name
		})

		requires := append([]string(nil), entry.Requires...)
		sort.Strings(requires)

		var verification *manifest.Verification
		if definition.Verification != nil {
			copy := *definition.Verification
			verification = &copy
		}

		result.Functions = append(result.Functions, Function{
			Name:                  definition.Name,
			Kind:                  definition.Kind,
			FunctionSpecVersion:   definition.SpecVersion,
			CapabilitySpecVersion: entry.SpecVersion,
			Fields:                fields,
			Verification:          verification,
			RequiredCapabilities:  requires,
		})
	}

	sort.Slice(result.Functions, func(i, j int) bool {
		return result.Functions[i].Name < result.Functions[j].Name
	})
	return result
}

func cloneField(field manifest.Field) manifest.Field {
	clone := field

	if field.Enum != nil {
		enum := *field.Enum
		enum.Values = append([]string(nil), field.Enum.Values...)
		sort.Strings(enum.Values)
		clone.Enum = &enum
	}
	if field.Validation != nil {
		validation := *field.Validation
		if field.Validation.MinLength != nil {
			value := *field.Validation.MinLength
			validation.MinLength = &value
		}
		if field.Validation.MaxLength != nil {
			value := *field.Validation.MaxLength
			validation.MaxLength = &value
		}
		clone.Validation = &validation
	}
	if field.Security != nil {
		security := *field.Security
		clone.Security = &security
	}

	return clone
}
