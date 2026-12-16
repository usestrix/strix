package app

import tea "github.com/charmbracelet/bubbletea"

// windowRelativeMouse moves a mouse event from screen buffer coordinates to
// coordinates relative to the visible window, which is what the layout math
// uses. On Windows, Bubble Tea passes on the console's dwMousePosition as is,
// and that position counts from the top of the whole screen buffer, scrollback
// included. When the window shows a part of the buffer further down, every click
// lands that many rows below the pointer. Elsewhere the origin is always 0,0.
func windowRelativeMouse(msg tea.MouseMsg, originX, originY int) tea.MouseMsg {
	msg.X -= originX
	msg.Y -= originY
	return msg
}
