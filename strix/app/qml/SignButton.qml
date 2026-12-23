import QtQuick
import QtQuick.Controls.Basic

// Only an icon; the text is for screen readers.
AbstractButton {
    id: button
    property string sign
    implicitWidth: 30
    implicitHeight: 30
    hoverEnabled: true
    focusPolicy: Qt.NoFocus
    Accessible.name: text
    background: Rectangle { radius: 6; color: button.hovered ? Theme.raised : "transparent" }
    contentItem: Item { Icon { anchors.centerIn: parent; name: button.sign; tone: Theme.faint } }
}
