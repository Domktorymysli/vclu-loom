package root

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// The clusters are generated from one data model directory (make gen); the node must claim
// that version, or TC_DeviceConformance checks every cluster revision against another spec.
func TestRevisionsMatchGeneratedDataModel(t *testing.T) {
	files, err := filepath.Glob("../../clusters/*/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no generated clusters: %v", err)
	}
	source := regexp.MustCompile(`(?m)^// Source: ([0-9.]+)/clusters/`)
	versions := map[string]bool{}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := source.FindSubmatch(src); m != nil {
			versions[string(m[1])] = true
		}
	}
	if len(versions) != 1 {
		t.Fatalf("want one data model version in clusters/, got %v", versions)
	}
	var version string
	for v := range versions {
		version = v
	}
	var major, minor, dot uint32
	if _, err := fmt.Sscanf(version, "%d.%d.%d", &major, &minor, &dot); err != nil {
		t.Fatal(err)
	}
	if want := major<<24 | minor<<16 | dot<<8; SpecificationVersion != want {
		t.Errorf("SpecificationVersion 0x%08X, data model %s wants 0x%08X", SpecificationVersion, version, want)
	}
	// connectedhomeip matter/testing/spec_parsing.py _DM_TO_DATA_MODEL_REVISION.
	revisions := map[string]uint16{"1.4": 18, "1.4.1": 18, "1.4.2": 19, "1.5": 19, "1.5.1": 20, "1.6": 21, "1.6.1": 21}
	if want, ok := revisions[version]; !ok || DataModelRevision != want {
		t.Errorf("DataModelRevision %d, data model %s wants %d", DataModelRevision, version, want)
	}
}
