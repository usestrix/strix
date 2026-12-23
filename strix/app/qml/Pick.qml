import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// Shows the chosen entry of a list and opens the list.
AbstractButton {
    id: pick
    property alias entries: list.entries
    property alias value: list.value
    property string placeholder
    readonly property var current: entries.find(entry => entry.value === value) || null
    signal chosen(string value)

    implicitHeight: 38
    leftPadding: 12
    rightPadding: 12
    enabled: entries.length > 0
    hoverEnabled: true
    Layout.fillWidth: true
    Accessible.role: Accessible.ComboBox
    onClicked: list.open()
    Keys.onDownPressed: list.open()
    Keys.onReturnPressed: list.open()
    background: Rectangle {
        radius: 8
        color: Theme.bg
        border { width: pick.visualFocus ? 2 : 1; color: pick.visualFocus || pick.hovered ? Theme.amber : Theme.line }
    }
    contentItem: RowLayout {
        PlainText { text: pick.current ? pick.current.title : pick.placeholder; color: pick.current ? Theme.text : Theme.faint; elide: Text.ElideRight; Layout.fillWidth: true }
        Icon { name: "chevron-down"; tone: Theme.faint }
    }
    PickList { id: list; onChosen: value => pick.chosen(value) }
}
