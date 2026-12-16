package app

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/usestrix/strix/tui/internal/protocol"
)

// cellOf finds where text is drawn in the sidebar, as the terminal would report
// a click on its first character.
func cellOf(t *testing.T, model Model, text string) (x, y int) {
	t.Helper()
	_, _, chatWidth, _ := model.layout()
	for row, line := range strings.Split(ansi.Strip(model.View()), "\n") {
		runes := []rune(line)
		if len(runes) <= chatWidth {
			continue
		}
		if idx := strings.Index(string(runes[chatWidth:]), text); idx >= 0 {
			return chatWidth + ansi.StringWidth(string(runes[chatWidth:])[:idx]), row
		}
	}
	t.Fatalf("%q is not drawn in the sidebar", text)
	return 0, 0
}

func pressAt(model Model, x, y int) Model {
	next, _ := model.updateMouse(tea.MouseMsg{X: x, Y: y, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft})
	return next.(Model)
}

func panelClickModel() Model {
	root := "root"
	model := New(nil)
	model.width, model.height = 140, 44
	model.showSplash = false
	model.ready = true
	model.snapshot = protocol.Snapshot{
		ScanState: "running",
		Targets:   []string{"http://x"},
		Agents: []protocol.Agent{
			{ID: "root", Name: "RootAgent", Status: "running"},
			{ID: "a", Name: "AlphaChild", Status: "running", ParentID: &root},
			{ID: "b", Name: "BravoChild", Status: "running", ParentID: &root},
		},
		Vulnerabilities: []map[string]any{
			{"id": "vuln-0001", "title": "FirstFinding", "severity": "high"},
			{"id": "vuln-0002", "title": "SecondFinding", "severity": "medium"},
		},
	}
	model.resizeViewport()
	return model
}

// A click selects the row under the pointer, not the one below it: the blank
// row under each panel header is part of the panel's top, not its list.
func TestClickSelectsTheAgentUnderThePointer(t *testing.T) {
	for _, name := range []string{"RootAgent", "AlphaChild", "BravoChild"} {
		model := panelClickModel()
		x, y := cellOf(t, model, name)
		got := pressAt(model, x, y)
		if selected := got.snapshot.Agents[got.selectedAgent].Name; selected != name {
			t.Fatalf("click on %s selected %s", name, selected)
		}
	}
}

func TestClickOpensTheFindingUnderThePointer(t *testing.T) {
	for _, title := range []string{"FirstFinding", "SecondFinding"} {
		model := panelClickModel()
		x, y := cellOf(t, model, title)
		got := pressAt(model, x, y)
		if got.modal != modalVulnerability {
			t.Fatalf("click on %s opened no finding", title)
		}
		if opened := got.snapshot.Vulnerabilities[got.selectedVuln]["title"]; opened != title {
			t.Fatalf("click on %s opened %v", title, opened)
		}
	}
}

func TestClickOnPanelHeaderBlankRowSelectsNothing(t *testing.T) {
	model := panelClickModel()
	x, y := cellOf(t, model, "RootAgent")
	model.selectedAgent = 2
	got := pressAt(model, x, y-1) // the blank row under "Agents (3)"
	if got.selectedAgent != 2 {
		t.Fatalf("click on the blank header row selected agent %d", got.selectedAgent)
	}
}
