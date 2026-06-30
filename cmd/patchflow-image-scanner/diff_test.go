package cmd

import (
	"testing"

	"github.com/patchflow/patchflow-is-cli/internal/model"
)

func TestVulnDelta(t *testing.T) {
	oldF := []model.Finding{
		{ID: "CVE-2023-0001/foo", VulnerabilityID: "CVE-2023-0001", PackageName: "foo", PackageType: "apk", Severity: model.SeverityHigh},
		{ID: "CVE-2023-0002/bar", VulnerabilityID: "CVE-2023-0002", PackageName: "bar", PackageType: "apk", Severity: model.SeverityMedium},
	}
	newF := []model.Finding{
		{ID: "CVE-2023-0001/foo", VulnerabilityID: "CVE-2023-0001", PackageName: "foo", PackageType: "apk", Severity: model.SeverityHigh},
		{ID: "CVE-2023-0003/baz", VulnerabilityID: "CVE-2023-0003", PackageName: "baz", PackageType: "npm", Severity: model.SeverityCritical},
	}

	newV, removed, unchanged := vulnDelta(oldF, newF)

	if len(newV) != 1 || newV[0].VulnerabilityID != "CVE-2023-0003" {
		t.Errorf("expected 1 new vuln CVE-2023-0003, got %+v", newV)
	}
	if len(removed) != 1 || removed[0].VulnerabilityID != "CVE-2023-0002" {
		t.Errorf("expected 1 removed vuln CVE-2023-0002, got %+v", removed)
	}
	if len(unchanged) != 1 || unchanged[0].VulnerabilityID != "CVE-2023-0001" {
		t.Errorf("expected 1 unchanged vuln CVE-2023-0001, got %+v", unchanged)
	}
}

func TestCountNewAboveSeverity(t *testing.T) {
	findings := []model.Finding{
		{VulnerabilityID: "CVE-1", Severity: model.SeverityCritical},
		{VulnerabilityID: "CVE-2", Severity: model.SeverityHigh},
		{VulnerabilityID: "CVE-3", Severity: model.SeverityMedium},
		{VulnerabilityID: "CVE-4", Severity: model.SeverityLow},
	}
	if countNewAboveSeverity(findings, "new-high") != 2 {
		t.Errorf("expected 2 at or above new-high")
	}
	if countNewAboveSeverity(findings, "any") != 4 {
		t.Errorf("expected 4 for any")
	}
	if countNewAboveSeverity(findings, "new-critical") != 1 {
		t.Errorf("expected 1 at or above new-critical")
	}
}

func TestComputeDeltaVulnDelta(t *testing.T) {
	old := &model.ScanResult{
		Image: model.ImageIdentity{Digest: "sha256:old"},
		Findings: []model.Finding{
			{Type: model.FindingTypeVulnerability, VulnerabilityID: "CVE-2023-0001", PackageName: "foo", PackageType: "apk"},
		},
	}
	new := &model.ScanResult{
		Image: model.ImageIdentity{Digest: "sha256:new"},
		Findings: []model.Finding{
			{Type: model.FindingTypeVulnerability, VulnerabilityID: "CVE-2023-0001", PackageName: "foo", PackageType: "apk"},
			{Type: model.FindingTypeVulnerability, VulnerabilityID: "CVE-2023-0003", PackageName: "baz", PackageType: "npm"},
		},
	}
	d := computeDelta(old, new)
	if len(d.NewVulns) != 1 {
		t.Errorf("expected 1 new vuln, got %d", len(d.NewVulns))
	}
	if len(d.UnchangedVulns) != 1 {
		t.Errorf("expected 1 unchanged vuln, got %d", len(d.UnchangedVulns))
	}
	if len(d.RemovedVulns) != 0 {
		t.Errorf("expected 0 removed vulns, got %d", len(d.RemovedVulns))
	}
}
