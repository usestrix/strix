import QtQuick
import QtQuick.Controls.Basic

TextField {
    id: field
    leftPadding: 12
    rightPadding: 12
    topPadding: 7
    bottomPadding: 7
    implicitHeight: 38
    color: Theme.text
    placeholderTextColor: Theme.faint
    selectionColor: Theme.amber
    selectedTextColor: Theme.bg
    font.pixelSize: 15
    Accessible.name: placeholderText
    background: Rectangle {
        radius: 8
        color: Theme.bg
        border { width: field.activeFocus ? 2 : 1; color: field.activeFocus ? Theme.amber : Theme.line }
    }
}
