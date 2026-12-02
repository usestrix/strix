package app

func (m *Model) navigatePromptHistory(older bool) bool {
	agentID := m.selectedAgentID()
	history := m.promptHistory[agentID]
	line := m.input.LineInfo()
	if older {
		if len(history) == 0 || m.input.Line() != 0 || line.RowOffset != 0 {
			return false
		}
		if m.historyOffset == 0 {
			m.historyDraft = m.input.Value()
		}
		if m.historyAgent != agentID {
			m.historyAgent = agentID
			m.historyOffset = 0
		}
		if m.historyOffset == len(history) {
			return true
		}
		m.historyOffset++
	} else {
		if m.historyOffset == 0 || m.input.Line() != m.input.LineCount()-1 || line.RowOffset != line.Height-1 {
			return false
		}
		if m.historyAgent != agentID {
			m.historyOffset = 1
		}
		m.historyOffset--
	}

	value := m.historyDraft
	if m.historyOffset == 0 {
		m.resetPromptHistoryNavigation()
	} else {
		value = history[len(history)-m.historyOffset]
	}
	m.input.SetValue(value)
	m.selection.active = false
	m.resizeViewport()
	return true
}

func (m *Model) resetPromptHistoryNavigation() {
	m.historyAgent = ""
	m.historyOffset = 0
	m.historyDraft = ""
}
