import QtQuick
import QtQuick.Controls.Basic

TextField {
    id: field
    property bool invalid: false
    property string prefix // Stands in front of the text and cannot be changed.
    leftPadding: prefix ? 13 + before.implicitWidth : 12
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
    PlainText { id: before; visible: !!field.prefix; x: 12; height: parent.height; verticalAlignment: Text.AlignVCenter; text: field.prefix; font: field.font; lineHeight: 1; color: Theme.faint; Accessible.ignored: true }
    background: Rectangle {
        radius: 8
        color: Theme.bg
        border { width: field.activeFocus ? 2 : 1; color: field.invalid ? Theme.red : field.activeFocus ? Theme.amber : Theme.line }
    }
}
