//go:build !windows

package app

// consoleWindowOrigin is 0,0 outside Windows: terminals report mouse positions
// relative to the visible window.
func consoleWindowOrigin() (x, y int) {
	return 0, 0
}
