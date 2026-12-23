import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// A box to tick, or one of several to choose from.
AbstractButton {
    id: choice
    property bool radio: false
    property bool chosen: false
    property string hint
    readonly property bool framed: radio

    padding: framed ? 9 : 0
    leftPadding: framed ? 12 : 0
    rightPadding: leftPadding
    hoverEnabled: true
    Layout.fillWidth: true
    Accessible.role: radio ? Accessible.RadioButton : Accessible.CheckBox
    Accessible.name: text
    Accessible.description: hint
    Accessible.checkable: true
    Accessible.checked: chosen
    HoverHandler { cursorShape: Qt.PointingHandCursor }
    background: Rectangle {
        radius: 8
        color: choice.framed && choice.chosen ? Theme.raised : "transparent"
        border { width: choice.framed || choice.visualFocus ? choice.visualFocus ? 2 : 1 : 0; color: choice.chosen || choice.visualFocus ? Theme.amber : Theme.line }
    }
    contentItem: RowLayout {
        spacing: 10
        Rectangle {
            Layout.alignment: Qt.AlignTop
            Layout.topMargin: 4
            implicitWidth: 15
            implicitHeight: 15
            radius: choice.radio ? 8 : 4
            color: choice.chosen && !choice.radio ? Theme.amber : Theme.bg
            border.color: choice.chosen || choice.hovered ? Theme.amber : Theme.faint
            Icon { visible: choice.chosen && !choice.radio; anchors.centerIn: parent; name: "check"; tone: Theme.bg; size: 12 }
            Rectangle { visible: choice.chosen && choice.radio; anchors.centerIn: parent; width: 7; height: 7; radius: 4; color: Theme.amber }
        }
        ColumnLayout {
            spacing: 0
            PlainText { text: choice.text; Accessible.ignored: true; wrapMode: Text.Wrap; Layout.fillWidth: true }
            PlainText { visible: !!choice.hint; text: choice.hint; Accessible.ignored: true; color: Theme.faint; font.pixelSize: 13; wrapMode: Text.Wrap; Layout.fillWidth: true }
        }
    }
}
