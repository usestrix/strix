import QtQuick
import QtQuick.Controls.Basic

Button {
    id: button
    property bool primary: false
    property bool chip: false
    property bool danger: false
    property bool chosen: false
    property string sign
    property bool busy: false
    property string tip
    readonly property color edge: danger ? Theme.red : Theme.amber
    readonly property bool lit: chosen || (enabled && hovered)

    leftPadding: chip ? 11 : 14
    rightPadding: leftPadding
    topPadding: chip ? 3 : 6
    bottomPadding: topPadding
    font.pixelSize: chip ? 13 : 15
    font.weight: primary ? Font.DemiBold : Font.Normal
    opacity: enabled ? 1 : 0.5
    scale: down ? 0.98 : 1
    Accessible.name: text
    Accessible.description: tip
    Keys.onReturnPressed: event => { if (!event.isAutoRepeat) click(); }
    Keys.onEnterPressed: event => { if (!event.isAutoRepeat) click(); }
    Behavior on scale { NumberAnimation { duration: 120 } }
    HoverHandler { cursorShape: button.enabled ? Qt.PointingHandCursor : Qt.ArrowCursor }

    ToolTip {
        id: hint
        visible: !!button.tip && button.enabled && button.hovered
        delay: 500
        contentItem: PlainText { text: button.tip; font.pixelSize: 13; wrapMode: Text.Wrap }
        contentWidth: Math.min(340, contentItem.implicitWidth)
        background: Rectangle { color: Theme.raised; border.color: Theme.line; radius: 8 }
    }
    contentItem: Item {
        implicitWidth: content.implicitWidth
        implicitHeight: content.implicitHeight
        Row {
            id: content
            anchors.centerIn: parent
            spacing: 6
            Spinner { visible: button.busy; tone: label.color; anchors.verticalCenter: parent.verticalCenter }
            Icon { visible: !!button.sign && !button.busy; name: button.sign; tone: label.color; anchors.verticalCenter: parent.verticalCenter }
            PlainText {
                id: label
                text: button.text
                Accessible.ignored: true
                font: button.font
                height: button.chip ? 20 : 24
                verticalAlignment: Text.AlignVCenter
                lineHeight: 1
                color: button.primary ? Theme.bg : button.danger && button.lit ? Theme.red : button.chip && !button.lit ? Theme.muted : Theme.text
            }
        }
    }
    background: Rectangle {
        radius: button.chip ? height / 2 : 8
        color: button.primary ? Theme.amber : button.chip && button.lit ? Theme.raised : "transparent"
        border.color: button.primary || button.lit ? button.edge : Theme.line
        Behavior on border.color { ColorAnimation { duration: 120 } }
        Rectangle {
            visible: button.visualFocus
            anchors.fill: parent
            anchors.margins: -4
            radius: parent.radius + 4
            color: "transparent"
            border { width: 2; color: Theme.amber }
        }
    }
}
