import QtQuick
import QtQuick.Layouts

Rectangle {
    id: panel
    property int number
    property string title
    property bool done: false
    property string doneText
    default property alias content: inside.data
    implicitHeight: inside.implicitHeight + inside.y + 16
    radius: 12
    color: Theme.card
    border.color: Theme.line

    RowLayout {
        visible: !!panel.title
        x: 16
        width: parent.width - 32
        height: 46
        spacing: 10
        Rectangle {
            implicitWidth: 24
            implicitHeight: 24
            radius: 12
            color: panel.done ? Theme.amber : "transparent"
            border.color: panel.done ? Theme.amber : Theme.line
            Behavior on color { ColorAnimation { duration: 250 } }
            Icon { visible: panel.done; anchors.centerIn: parent; name: "check"; tone: Theme.bg; size: 14; Accessible.role: Accessible.Graphic; Accessible.name: panel.doneText }
            PlainText { visible: !panel.done; anchors.centerIn: parent; text: panel.number; color: Theme.muted; font.pixelSize: 13; lineHeight: 1 }
        }
        PlainText { text: panel.title; font.weight: Font.DemiBold; elide: Text.ElideRight; Layout.fillWidth: true; Accessible.role: Accessible.Heading }
    }
    Rectangle { visible: !!panel.title; y: 46; width: parent.width; height: 1; color: Theme.line }
    ColumnLayout { id: inside; x: 16; y: panel.title ? 61 : 14; width: parent.width - 32; spacing: 12 }
}
