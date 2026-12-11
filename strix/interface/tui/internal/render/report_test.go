package render

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

// The payloads below are the ones the reporting tool actually returns on each
// path; they were captured by driving `_do_create`, `_do_update` and
// `_do_delete` and reading the JSON they hand back.

func reportArgs() map[string]any {
	return map[string]any{
		"title":              "SQL injection in /api/login",
		"description":        "The `username` parameter is concatenated into the SQL query.",
		"impact":             "Authentication bypass for any account.",
		"target":             "app.acme.test",
		"endpoint":           "/api/login",
		"method":             "POST",
		"technical_analysis": "The handler builds the query by string formatting.",
		"poc_description":    "1. POST the payload.",
		"poc_script_code":    "username=' OR 1=1--",
		"remediation_steps":  "Use parameterized queries.",
	}
}

func TestCreateVulnerabilityReportRejectionIsRenderedAsARejection(t *testing.T) {
	cases := []struct {
		name   string
		result map[string]any
		want   []string
	}{
		{
			name: "validation failure",
			result: map[string]any{
				"success": false,
				"error":   "Validation failed",
				"errors":  []any{"Title cannot be empty", "cvss_breakdown: must be an object with the 8 CVSS metrics"},
			},
			want: []string{"✗ Not filed", "Title cannot be empty", "cvss_breakdown: must be an object with the 8 CVSS metrics"},
		},
		{
			name: "dedupe rejection",
			result: map[string]any{
				"success":         false,
				"error":           "Potential duplicate of 'SQLi in login' (id=vuln-000...) — do not re-report the same vulnerability",
				"duplicate_of":    "vuln-0001",
				"duplicate_title": "SQLi in login",
			},
			want: []string{"✗ Not filed", "Potential duplicate of 'SQLi in login'"},
		},
		{
			name: "persistence exception",
			result: map[string]any{
				"success": false,
				"error":   "Failed to create vulnerability report: disk full. The finding was not stored; file it again.",
			},
			want: []string{"✗ Not filed", "The finding was not stored"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := ansi.Strip(Tool(tool("create_vulnerability_report", reportArgs(), c.result, "failed")))
			requireContains(t, out, append([]string{"Vulnerability Report", "SQL injection in /api/login"}, c.want...)...)
			// The report body is built from the arguments, so a rejection must
			// not render the sections that read as a filed finding.
			for _, unwanted := range []string{"Remediation", "PoC Description", "Impact"} {
				if strings.Contains(out, unwanted) {
					t.Fatalf("rejection rendered a filed report section %q:\n%s", unwanted, out)
				}
			}
		})
	}
}

func TestCreateVulnerabilityReportThatWasNotStoredIsRenderedAsNotStored(t *testing.T) {
	// success: true with a warning: the tool reports no error, but the finding
	// is not on file. A success-only check would render this as filed.
	result := map[string]any{
		"success": true,
		"message": "Vulnerability report 'SQL injection in /api/login' created (not persisted)",
		"warning": "Report could not be persisted - report state unavailable",
	}
	out := ansi.Strip(Tool(tool("create_vulnerability_report", reportArgs(), result, "completed")))
	requireContains(t, out, "⚠ Not stored", "Report could not be persisted")
	if strings.Contains(out, "Remediation") {
		t.Fatalf("a report that was never stored rendered as filed:\n%s", out)
	}
}

func TestUpdateVulnerabilityReportRejectionIsRenderedAsARejection(t *testing.T) {
	args := map[string]any{"report_id": "vuln-0001", "update_reason": "tighten the impact", "impact": "New impact."}
	cases := []struct {
		name   string
		result map[string]any
		want   string
	}{
		{
			name: "validation failure",
			result: map[string]any{
				"success": false,
				"error":   "update_reason cannot be empty - name the report you are revising and state what you learned that it does not yet carry",
			},
			want: "update_reason cannot be empty",
		},
		{
			name: "unknown report",
			result: map[string]any{
				"success":   false,
				"error":     "Report with id 'vuln-9999' not found",
				"report_id": "vuln-9999",
			},
			want: "Report with id 'vuln-9999' not found",
		},
		{
			name: "persistence exception",
			result: map[string]any{
				"success":   false,
				"error":     "Failed to revise report 'vuln-0001': disk full. The report still carries its previous content; retry the update.",
				"report_id": "vuln-0001",
			},
			want: "The report still carries its previous content",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := ansi.Strip(Tool(tool("update_vulnerability_report", args, c.result, "failed")))
			requireContains(t, out, "Vulnerability Report Updated", "vuln-0001", "✗ Not filed", c.want)
			if strings.Contains(out, "New impact.") {
				t.Fatalf("a rejected revision rendered its new content:\n%s", out)
			}
		})
	}
}

func TestAFiledVulnerabilityReportStillRendersInFull(t *testing.T) {
	// The positive case: the fix must not be satisfiable by refusing everything.
	result := map[string]any{
		"success":    true,
		"message":    "Vulnerability report 'SQL injection in /api/login' created successfully",
		"report_id":  "vuln-0001",
		"severity":   "critical",
		"cvss_score": 9.1,
	}
	out := ansi.Strip(Tool(tool("create_vulnerability_report", reportArgs(), result, "completed")))
	requireContains(t, out,
		"🐞 Vulnerability Report",
		"SQL injection in /api/login",
		"CRITICAL",
		"9.1",
		"app.acme.test",
		"Endpoint: /api/login",
		"Description",
		"Impact",
		"PoC Description",
		"Remediation",
	)
	for _, unwanted := range []string{"Not filed", "Not stored"} {
		if strings.Contains(out, unwanted) {
			t.Fatalf("a filed report rendered a rejection marker %q:\n%s", unwanted, out)
		}
	}
}

func TestADeletedVulnerabilityReportStillRendersItsError(t *testing.T) {
	result := map[string]any{
		"success":   false,
		"error":     "Failed to delete report 'vuln-9999': disk full. The report is still on file; retry the deletion.",
		"report_id": "vuln-9999",
	}
	out := ansi.Strip(Tool(tool("delete_vulnerability_report", map[string]any{"report_id": "vuln-9999", "delete_reason": "disproved by re-test"}, result, "failed")))
	requireContains(t, out, "Vulnerability Report Deleted", "The report is still on file")
}
