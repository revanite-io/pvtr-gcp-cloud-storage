package evaluation_plans

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// evaluatedCatalog is the catalog main.go passes to AddEvaluationSuite.
const evaluatedCatalog = "CCC.ObjStor.Controls"

// catalogFile mirrors just enough of the Gemara Layer 2 catalog schema to
// collect assessment requirement ids and the controls a catalog imports.
type catalogFile struct {
	Metadata struct {
		ID string `yaml:"id"`
	} `yaml:"metadata"`
	Controls []struct {
		ID                     string `yaml:"id"`
		AssessmentRequirements []struct {
			ID string `yaml:"id"`
		} `yaml:"assessment-requirements"`
	} `yaml:"controls"`
	Imports []struct {
		ReferenceID string `yaml:"reference-id"`
		Entries     []struct {
			ReferenceID string `yaml:"reference-id"`
		} `yaml:"entries"`
	} `yaml:"imports"`
}

// TestPlanCoversCatalog asserts a bidirectional match between the CCC plan
// map and the requirements a run evaluates: those of the evaluated catalog
// plus those of every control it imports from the other vendored catalogs.
// A requirement with no steps reports Unknown, and a key that matches no
// requirement never runs, so catalog upgrades cannot silently orphan either
// side.
func TestPlanCoversCatalog(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "data", "catalogs", "*.yaml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no catalog files found: %v", err)
	}

	catalogs := map[string]catalogFile{}
	prefixes := map[string]bool{}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading %s: %v", path, err)
		}
		var catalog catalogFile
		if err := yaml.Unmarshal(raw, &catalog); err != nil {
			t.Fatalf("parsing %s: %v", path, err)
		}
		catalogs[catalog.Metadata.ID] = catalog
		for _, control := range catalog.Controls {
			// Namespace prefix, e.g. "CCC.ObjStor." from "CCC.ObjStor.CN01"
			if i := strings.LastIndex(control.ID, "."); i > 0 {
				prefixes[control.ID[:i+1]] = true
			}
		}
	}

	evaluated, ok := catalogs[evaluatedCatalog]
	if !ok {
		t.Fatalf("no vendored catalog has id %s", evaluatedCatalog)
	}

	catalogIDs := map[string]bool{}
	for _, control := range evaluated.Controls {
		for _, requirement := range control.AssessmentRequirements {
			catalogIDs[requirement.ID] = true
		}
	}
	for _, imp := range evaluated.Imports {
		source, ok := catalogs[imp.ReferenceID]
		if !ok {
			t.Errorf("%s imports from %s, which is not vendored", evaluatedCatalog, imp.ReferenceID)
			continue
		}
		for _, entry := range imp.Entries {
			found := false
			for _, control := range source.Controls {
				if control.ID != entry.ReferenceID {
					continue
				}
				found = true
				for _, requirement := range control.AssessmentRequirements {
					catalogIDs[requirement.ID] = true
				}
			}
			if !found {
				t.Errorf("imported control %s is not in %s", entry.ReferenceID, imp.ReferenceID)
			}
		}
	}
	if len(catalogIDs) == 0 {
		t.Fatal("no assessment requirements parsed from catalogs")
	}

	inScope := func(id string) bool {
		for prefix := range prefixes {
			if strings.HasPrefix(id, prefix) {
				return true
			}
		}
		return false
	}

	for id := range catalogIDs {
		if _, ok := CCC[id]; !ok {
			t.Errorf("evaluated requirement %s has no entry in the CCC plan map", id)
		}
	}
	for id := range CCC {
		if inScope(id) && !catalogIDs[id] {
			t.Errorf("plan map key %s is not an evaluated requirement", id)
		}
	}
}
