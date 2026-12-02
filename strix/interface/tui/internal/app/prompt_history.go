package app

type agentPrompt struct {
	history []string
	draft   string
}

func (m *Model) setAgentPrompt(agentID string, prompt agentPrompt) {
	if m.agentPrompts == nil {
		m.agentPrompts = make(map[string]agentPrompt)
	}
	m.agentPrompts[agentID] = prompt
}

func (m *Model) switchAgentPrompt(previousID, agentID string) {
	if previousID == agentID {
		return
	}
	previous := m.agentPrompts[previousID]
	current := m.input.Value()
	if m.historyOffset == 0 || current != previous.history[len(previous.history)-m.historyOffset] {
		previous.draft = current
		m.setAgentPrompt(previousID, previous)
	}
	m.historyOffset = 0
	if draft := m.agentPrompts[agentID].draft; draft != current {
		m.input.SetValue(draft)
		m.selection.active = false
		m.resizeViewport()
	}
}

func (m *Model) navigatePromptHistory(older bool) bool {
	agentID := m.selectedAgentID()
	prompt := m.agentPrompts[agentID]
	history := prompt.history
	line := m.input.LineInfo()
	if older {
		if len(history) == 0 || m.input.Line() != 0 || line.RowOffset != 0 {
			return false
		}
		if m.historyOffset == 0 {
			prompt.draft = m.input.Value()
			m.setAgentPrompt(agentID, prompt)
		}
		if m.historyOffset == len(history) {
			return true
		}
		m.historyOffset++
	} else {
		if m.historyOffset == 0 || m.input.Line() != m.input.LineCount()-1 || line.RowOffset != line.Height-1 {
			return false
		}
		m.historyOffset--
	}

	value := prompt.draft
	if m.historyOffset > 0 {
		value = history[len(history)-m.historyOffset]
	}
	m.input.SetValue(value)
	m.selection.active = false
	m.resizeViewport()
	return true
}
