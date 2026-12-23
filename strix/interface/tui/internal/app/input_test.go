// Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)

package app

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/usestrix/strix/tui/internal/protocol"
)

func inputModel(t *testing.T) Model {
	t.Helper()
	model := New(nil)
	model.showSplash = false
	model.ready = true
	model.width, model.height = 130, 40
	model.resizeViewport()
	return model
}

func TestPromptHistoryRecallsNewestFirstAndRestoresDraft(t *testing.T) {
	model := inputModel(t)
	model.snapshot.Agents = []protocol.Agent{{ID: "agent"}}
	press := func(key tea.KeyType, want string) {
		t.Helper()
		updated, _ := model.Update(tea.KeyMsg{Type: key})
		model = updated.(Model)
		if got := model.input.Value(); got != want {
			t.Fatalf("after %s, input = %q, want %q", key, got, want)
		}
	}
	for _, message := range []string{"first", "second", " second ", "third"} {
		model.input.SetValue(message)
		press(tea.KeyEnter, "")
	}
	const draft = "  unfinished draft  "
	model.input.SetValue(draft)
	press(tea.KeyDown, draft)
	press(tea.KeyUp, "third")
	press(tea.KeyUp, "second")
	press(tea.KeyUp, "first")
	press(tea.KeyUp, "first")
	press(tea.KeyDown, "second")
	press(tea.KeyDown, "third")
	press(tea.KeyDown, draft)
	press(tea.KeyDown, draft)
	press(tea.KeyUp, "third")
	press(tea.KeyEnter, "")
	press(tea.KeyDown, "")
	press(tea.KeyUp, "third")
	press(tea.KeyUp, "second")
}

func TestPromptHistoryPreservesVerticalEditing(t *testing.T) {
	for _, wrapped := range []bool{false, true} {
		model := inputModel(t)
		model.snapshot.Agents = []protocol.Agent{{ID: "agent"}}
		model.input.SetValue("prior\nmessage")
		press := func(key tea.KeyType) {
			updated, _ := model.Update(tea.KeyMsg{Type: key})
			model = updated.(Model)
		}
		press(tea.KeyEnter)

		draft := "unfinished\ndraft"
		if wrapped {
			draft = strings.Repeat("draft ", model.input.Width()/6+3)
		}
		model.input.SetValue(draft)
		press(tea.KeyUp)
		if model.input.Value() != draft {
			t.Fatalf("wrapped=%v: Up within the draft recalled history", wrapped)
		}
		press(tea.KeyDown)
		if model.input.Value() != draft {
			t.Fatalf("wrapped=%v: Down within the draft changed the text", wrapped)
		}
		press(tea.KeyUp)
		press(tea.KeyUp)
		if model.input.Value() != "prior\nmessage" || model.input.Height() != 2 {
			t.Fatalf("wrapped=%v: Up at the top did not recall and resize for multiline history", wrapped)
		}
		press(tea.KeyUp)
		press(tea.KeyDown)
		if model.input.Value() != "prior\nmessage" {
			t.Fatalf("wrapped=%v: Down within recalled message did not move the cursor normally", wrapped)
		}
		press(tea.KeyDown)
		if model.input.Value() != draft {
			t.Fatalf("wrapped=%v: Down at the bottom did not restore the draft", wrapped)
		}
	}
}

func TestPromptHistoryUsesSelectedLiveAgentOnly(t *testing.T) {
	model := inputModel(t)
	model.snapshot.Agents = []protocol.Agent{{ID: "first"}, {ID: "second"}}
	press := func(key tea.KeyType) {
		updated, _ := model.Update(tea.KeyMsg{Type: key})
		model = updated.(Model)
	}
	model.input.SetValue("message to first")
	press(tea.KeyEnter)
	model.selectedAgent = 1
	press(tea.KeyUp)
	if model.input.Value() != "" {
		t.Fatal("recalled message sent to a different agent")
	}
	model.input.SetValue("message to second")
	press(tea.KeyEnter)
	model.selectedAgent = 0
	model.snapshot.SetupMode = true
	press(tea.KeyUp)
	if model.input.Value() != "" {
		t.Fatal("recalled live history in setup")
	}
	model.snapshot.SetupMode = false
	press(tea.KeyUp)
	if model.input.Value() != "message to first" {
		t.Fatal("did not recall the selected agent's last message")
	}
}

func TestPromptHistoryExitsWhenSelectedAgentChanges(t *testing.T) {
	first := protocol.Agent{ID: "first", Name: "First"}
	second := protocol.Agent{ID: "second", Name: "Second"}
	for _, tc := range []struct {
		name   string
		edited bool
		change func(*testing.T, Model) Model
	}{
		{"keyboard", true, func(_ *testing.T, model Model) Model {
			model.focus = focusAgents
			updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyDown})
			return updated.(Model)
		}},
		{"mouse", false, func(_ *testing.T, model Model) Model {
			_, _, width, _ := model.layout()
			updated, _ := model.Update(tea.MouseMsg{
				X: width + 1, Y: model.viewerHeight() + panelBodyTop + 1, // second agent row
				Button: tea.MouseButtonLeft, Action: tea.MouseActionPress,
			})
			return updated.(Model)
		}},
		{"scroll selection", false, func(_ *testing.T, model Model) Model {
			model.agentOffset = 1
			model.keepAgentSelectionInWindow()
			return model
		}},
		{"bootstrap", false, func(t *testing.T, model Model) Model {
			model.handleEnvelope(bootstrapEnvelope(t, "agents", 1, second))
			return model
		}},
		{"delta", false, func(t *testing.T, model Model) Model {
			model.handleEnvelope(bootstrapEnvelope(t, "agents", 1, first, second))
			delta := protocol.CollectionDelta{
				Collection: "agents", BaseRevision: 1, Revision: 2, NextCursor: 1, Done: true,
				Operations: []protocol.CollectionOperation{{Op: "delete", ID: first.ID}},
			}
			model.handleEnvelope(protocol.Envelope{Type: "collection_delta", Payload: rawJSON(t, delta)})
			return model
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model := inputModel(t)
			model.snapshot.Agents = []protocol.Agent{first, second}
			press := func(key tea.KeyType) {
				updated, _ := model.Update(tea.KeyMsg{Type: key})
				model = updated.(Model)
			}
			model.selectAgent(1)
			model.input.SetValue("second history")
			press(tea.KeyEnter)
			model.input.SetValue("draft for second")
			model.selectAgent(0)
			model.input.SetValue("first history")
			press(tea.KeyEnter)
			model.input.SetValue("original draft")
			press(tea.KeyUp)
			if model.input.Value() != "first history" {
				t.Fatal("expected to be browsing first agent history")
			}

			// Refreshes that keep the same selected agent must not end browsing.
			model.handleEnvelope(stateEnvelope(t, 1, protocol.Snapshot{ScanState: "running"}))
			if model.input.Value() != "first history" {
				t.Fatal("refresh without a selection change ended browsing")
			}
			want := "original draft"
			if tc.edited {
				want = "edited recall"
				model.input.SetValue(want)
			}
			model = tc.change(t, model)
			if agent := model.selectedAgentID(); agent != second.ID {
				t.Fatalf("selection = %q, want %q", agent, second.ID)
			}
			model.focus = focusInput
			model.input.Focus()
			press(tea.KeyDown)
			if got := model.input.Value(); got != "draft for second" {
				t.Fatalf("switch or Down replaced the second agent's draft: got %q", got)
			}
			model.input.SetValue("new draft for second")
			press(tea.KeyUp)
			if model.input.Value() != "second history" {
				t.Fatal("did not recall second agent history")
			}
			press(tea.KeyDown)
			if model.input.Value() != "new draft for second" {
				t.Fatal("did not restore the new draft")
			}
			model.replaceAgents([]protocol.Agent{first, second})
			model.selectAgent(0)
			if got := model.input.Value(); got != want {
				t.Fatalf("first agent's draft after returning = %q, want %q", got, want)
			}
			press(tea.KeyUp)
			press(tea.KeyEnter)
			model.selectAgent(1)
			model.selectAgent(0)
			if got := model.input.Value(); got != "" {
				t.Fatalf("submitted draft reappeared: %q", got)
			}
		})
	}
}

func TestInputGrowsWithContentUpToCap(t *testing.T) {
	model := inputModel(t)
	// The live composer opens at a single row, out of the trace's way.
	if got := model.input.Height(); got != 1 {
		t.Fatalf("empty composer height = %d, want 1", got)
	}
	model.input.SetValue(strings.Repeat("line\n", 4) + "line")
	model.resizeViewport()
	if got := model.input.Height(); got != 5 {
		t.Fatalf("5-line composer height = %d, want 5", got)
	}
	model.input.SetValue(strings.Repeat("line\n", 19) + "line")
	model.resizeViewport()
	if got := model.input.Height(); got != maxInputLines {
		t.Fatalf("20-line composer height = %d, want %d", got, maxInputLines)
	}
}

// The launch composer opens with room to breathe; the live one stays a single
// row until there is something to show, as it always has.
func TestComposerOpeningHeightPerMode(t *testing.T) {
	live := inputModel(t)
	if got := live.input.Height(); got != 1 {
		t.Fatalf("live composer opens at %d rows, want 1", got)
	}

	setup := inputModel(t)
	setup.snapshot.SetupMode = true
	setup.resizeViewport()
	if got := setup.input.Height(); got != minInputLines {
		t.Fatalf("launch composer opens at %d rows, want %d", got, minInputLines)
	}
}

// A prompt with no newline in it still has to grow the composer once it wraps.
func TestInputGrowsWithSoftWrappedLine(t *testing.T) {
	for _, setup := range []bool{false, true} {
		model := inputModel(t)
		model.snapshot.SetupMode = setup
		model.resizeViewport()
		floor, _ := model.composerBounds()
		if got := model.input.Height(); got != floor {
			t.Fatalf("setup=%v: empty composer height = %d, want floor %d", setup, got, floor)
		}
		width := model.input.Width()
		model.input.SetValue(strings.Repeat("x", width*5-1))
		model.resizeViewport()
		// Five rows of text; the textarea adds a trailing row when the last one
		// is full, so the cursor stays visible.
		if got := model.input.Height(); got < 5 || got > 6 {
			t.Fatalf("setup=%v: wrapped composer height = %d, want 5 or 6", setup, got)
		}
		model.input.SetValue(strings.Repeat("x", width*maxInputLines*2))
		model.resizeViewport()
		if got := model.input.Height(); got != maxInputLines {
			t.Fatalf("setup=%v: overlong composer height = %d, want %d", setup, got, maxInputLines)
		}
	}
}

// The composer never takes more than a third of a short terminal.
func TestInputHeightCappedOnShortTerminal(t *testing.T) {
	model := inputModel(t)
	model.width, model.height = 130, 15
	model.input.SetValue(strings.Repeat("line\n", 10) + "line")
	model.resizeViewport()
	if got := model.input.Height(); got != 5 {
		t.Fatalf("composer height on a 15-row terminal = %d, want 5", got)
	}
}

// The rendered frame must be exactly the terminal size at every step of
// typing. A composer that renders one cell too wide gets re-wrapped into an
// extra row, which pushes the frame past the bottom of the terminal and makes
// the screen jump at wrap points.
func TestFrameFitsTerminalWhileTyping(t *testing.T) {
	sizes := [][2]int{{130, 40}, {100, 30}, {80, 24}}
	for _, setup := range []bool{false, true} {
		for _, size := range sizes {
			model := New(nil)
			model.showSplash, model.ready, model.focus = false, true, focusInput
			model.width, model.height = size[0], size[1]
			model.snapshot = protocol.Snapshot{SetupMode: setup, Model: "anthropic/claude-sonnet-4-5"}
			if !setup {
				model.snapshot.Agents = []protocol.Agent{{ID: "a1", Name: "recon", Status: "running"}}
			}
			model.resizeViewport()
			for i, r := range strings.Repeat("alpha bravo charlie delta echo foxtrot ", 6) {
				updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
				model = updated.(Model)
				rows := strings.Split(model.View(), "\n")
				if len(rows) != size[1] {
					t.Fatalf("setup=%v %v: after %d chars the frame is %d rows, want %d",
						setup, size, i+1, len(rows), size[1])
				}
				for row, line := range rows {
					if width := lipgloss.Width(line); width != size[0] {
						t.Fatalf("setup=%v %v: after %d chars row %d is %d cells, want %d",
							setup, size, i+1, row, width, size[0])
					}
				}
			}
		}
	}
}

// The launch column is anchored: growing the composer must not walk the
// wordmark and the prompt up the screen.
func TestLaunchColumnHoldsStillWhileComposerGrows(t *testing.T) {
	model := New(nil)
	model.showSplash, model.ready, model.focus = false, true, focusInput
	model.width, model.height = 130, 40
	model.snapshot = protocol.Snapshot{SetupMode: true}
	model.resizeViewport()
	composerRow := func() int {
		for row, line := range strings.Split(ansi.Strip(model.View()), "\n") {
			if strings.Contains(line, "╭") {
				return row
			}
		}
		return -1
	}
	want := composerRow()
	for i, r := range strings.Repeat("alpha bravo charlie delta echo ", 12) {
		updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		model = updated.(Model)
		if got := composerRow(); got != want {
			t.Fatalf("after %d chars the composer moved to row %d, want %d (height %d)",
				i+1, got, want, model.input.Height())
		}
	}
	if model.input.Height() < 5 {
		t.Fatalf("composer only grew to %d rows; the test is not exercising growth", model.input.Height())
	}
}

func TestCtrlJInsertsNewline(t *testing.T) {
	model := inputModel(t)
	model.input.SetValue("hello")
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyCtrlJ})
	model = updated.(Model)
	if got := model.input.Value(); got != "hello\n" {
		t.Fatalf("value after ctrl+j = %q, want %q", got, "hello\n")
	}
}

func TestEnterSubmitsTrimmedMultilineMessage(t *testing.T) {
	model := inputModel(t)
	model.input.SetValue("first\nsecond ")
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(Model)
	if got := model.input.Value(); got != "" {
		t.Fatalf("composer not cleared after submit: %q", got)
	}
	if got := model.input.Height(); got != 1 {
		t.Fatalf("composer height after submit = %d, want 1", got)
	}
}

func TestDragSelectionInInputCopiesText(t *testing.T) {
	model := inputModel(t)
	copied := ""
	original := writeClipboard
	writeClipboard = func(text string) error {
		copied = text
		return nil
	}
	defer func() { writeClipboard = original }()

	model.input.SetValue("copy me please")
	model.resizeViewport()
	top := model.inputTop()

	updated, _ := model.updateMouse(tea.MouseMsg{
		X: 4, Y: top + 1, Button: tea.MouseButtonLeft, Action: tea.MouseActionPress,
	})
	model = updated.(Model)
	if !model.selection.dragging || model.selection.region != regionInput {
		t.Fatalf("press in the composer did not start an input selection: %+v", model.selection)
	}
	updated, _ = model.updateMouse(tea.MouseMsg{X: 10, Y: top + 1, Action: tea.MouseActionMotion})
	model = updated.(Model)
	updated, cmd := model.updateMouse(tea.MouseMsg{Action: tea.MouseActionRelease})
	model = updated.(Model)
	if cmd == nil {
		t.Fatal("input selection release produced no copy command")
	}
	if msg, ok := cmd().(selectionCopiedMsg); !ok || msg.err != nil {
		t.Fatalf("unexpected copy result: %#v", cmd())
	}
	if copied != "copy me" {
		t.Fatalf("copied %q, want %q", copied, "copy me")
	}
}
