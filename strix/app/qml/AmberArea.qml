import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// Grows with its text, so that the page has only one scroll bar. Tab moves on, as on the web page.
TextArea {
    id: area
    property int rows: 2
    textFormat: TextEdit.PlainText
    wrapMode: TextEdit.WrapAnywhere
    leftPadding: 12
    rightPadding: 12
    topPadding: 7
    bottomPadding: 7
    implicitHeight: Math.max(rows * metrics.height, contentHeight) + topPadding + bottomPadding + 2
    color: Theme.text
    placeholderTextColor: Theme.faint
    selectionColor: Theme.amber
    selectedTextColor: Theme.bg
    selectByMouse: true
    font.pixelSize: 15
    Layout.fillWidth: true
    Keys.priority: Keys.BeforeItem
    Keys.onTabPressed: nextItemInFocusChain(true).forceActiveFocus(Qt.TabFocusReason)
    Keys.onBacktabPressed: nextItemInFocusChain(false).forceActiveFocus(Qt.BacktabFocusReason)
    FontMetrics { id: metrics; font: area.font }
    background: Rectangle {
        radius: 8
        color: Theme.bg
        border { width: area.activeFocus ? 2 : 1; color: area.activeFocus ? Theme.amber : Theme.line }
    }
}
