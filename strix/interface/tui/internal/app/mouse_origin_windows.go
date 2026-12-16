//go:build windows

package app

import "golang.org/x/sys/windows"

// consoleWindowOrigin returns the buffer cell shown at the top left corner of
// the console window. It is 0,0 when stdout is not a console.
func consoleWindowOrigin() (x, y int) {
	handle, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	if err != nil {
		return 0, 0
	}
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(handle, &info); err != nil {
		return 0, 0
	}
	return int(info.Window.Left), int(info.Window.Top)
}
