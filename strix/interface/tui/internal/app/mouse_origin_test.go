package app

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestWindowRelativeMouseSubtractsConsoleWindowOrigin(t *testing.T) {
	// A Windows console scrolled 40 rows into its buffer reports a click on the
	// window's third row as buffer row 42.
	msg := tea.MouseMsg{X: 10, Y: 42, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft}
	got := windowRelativeMouse(msg, 0, 40)
	if got.X != 10 || got.Y != 2 {
		t.Fatalf("got X=%d Y=%d, want X=10 Y=2", got.X, got.Y)
	}
	if got.Action != msg.Action || got.Button != msg.Button {
		t.Fatalf("button state changed: %+v", got)
	}
}

func TestWindowRelativeMouseKeepsWindowCoordinates(t *testing.T) {
	msg := tea.MouseMsg{X: 7, Y: 3}
	if got := windowRelativeMouse(msg, 0, 0); got != msg {
		t.Fatalf("got %+v, want %+v", got, msg)
	}
}
