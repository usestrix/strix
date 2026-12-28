package app

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
)

func TestSafeHyperlinkURLRejectsUnsafeValues(t *testing.T) {
	if _, ok := safeHyperlinkURL("javascript:alert(1)"); ok {
		t.Fatal("non-http scheme must not be emitted as a hyperlink")
	}
	if _, ok := safeHyperlinkURL("http://127.0.0.1:52000/\x07\x1b]0;x\x07"); ok {
		t.Fatal("URL carrying control bytes must be rejected")
	}
	clean, ok := safeHyperlinkURL("http://127.0.0.1:52000/path?token=a;b")
	if !ok {
		t.Fatal("a valid http URL must be accepted")
	}
	if strings.ContainsAny(clean, ";\x07\x1b") {
		t.Fatalf("OSC-dangerous bytes not stripped from URL: %q", clean)
	}
}

func TestHyperlinkBlockFallsBackForUnsafeURL(t *testing.T) {
	out := hyperlinkBlock("file:///etc/passwd", 80, lipgloss.NewStyle())
	if strings.Contains(out, "\x1b]8;") {
		t.Fatalf("an unsafe URL must not emit an OSC 8 hyperlink: %q", out)
	}
}

func TestSanitizeTitleStripsOSCBytes(t *testing.T) {
	got := sanitizeTitle("strix;\x07\x1b]0;pwn\x07")
	if strings.ContainsAny(got, ";\x07\x1b") {
		t.Fatalf("sanitized title still carries OSC-dangerous bytes: %q", got)
	}
	if got != "strix]0pwn" {
		t.Fatalf("unexpected sanitized title: %q", got)
	}
}
