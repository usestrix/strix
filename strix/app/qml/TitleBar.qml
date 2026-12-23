import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Window

// Where the system draws no frame around the window, see FRAME in window.py.
Item {
    id: bar
    required property ApplicationWindow frame
    readonly property bool full: frame.visibility === Window.Maximized || frame.visibility === Window.FullScreen

    function toggle() {
        if (full) frame.showNormal();
        else frame.showMaximized();
    }

    implicitHeight: 34
    z: 1
    DragHandler { target: null; onActiveChanged: if (active) bar.frame.startSystemMove() }
    TapHandler { onDoubleTapped: bar.toggle() }
    PlainText {
        anchors { left: parent.left; leftMargin: 20; right: buttons.left; rightMargin: 12; verticalCenter: parent.verticalCenter }
        text: bar.frame.title
        color: bar.frame.active ? Theme.muted : Theme.faint
        font.pixelSize: 13
        elide: Text.ElideRight
    }

    component Control: AbstractButton {
        id: control
        property string sign
        property bool danger: false
        implicitWidth: 46
        implicitHeight: 34
        // As in other windows, the Tab key goes through the content only.
        focusPolicy: Qt.NoFocus
        hoverEnabled: true
        Accessible.name: text
        background: Rectangle { color: !control.hovered ? "transparent" : control.danger ? Theme.severity.critical : Theme.raised }
        contentItem: Item { Icon { anchors.centerIn: parent; name: control.sign; size: 15; tone: control.hovered ? Theme.text : Theme.muted } }
    }
    Row {
        id: buttons
        anchors.right: parent.right
        Control { objectName: "minimize"; text: "Minimize"; sign: "minus"; onClicked: bar.frame.showMinimized() }
        Control { objectName: "maximize"; text: bar.full ? "Restore" : "Maximize"; sign: bar.full ? "copy" : "square"; onClicked: bar.toggle() }
        Control { objectName: "close"; text: "Close"; sign: "x"; danger: true; onClicked: bar.frame.close() }
    }
    Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: Theme.line }

    // The edges of the whole window. They reach out of this bar, which is above the content.
    Item {
        width: bar.frame.width
        height: bar.frame.height
        visible: !bar.full
        Rectangle { anchors.fill: parent; color: "transparent"; border.color: Theme.line }
        Repeater {
            model: [Qt.LeftEdge, Qt.RightEdge, Qt.TopEdge, Qt.BottomEdge, Qt.LeftEdge | Qt.TopEdge, Qt.RightEdge | Qt.BottomEdge, Qt.RightEdge | Qt.TopEdge, Qt.LeftEdge | Qt.BottomEdge]
            MouseArea {
                required property int modelData
                required property int index
                readonly property bool corner: index > 3
                readonly property int reach: corner ? 12 : 5
                objectName: "edge" + modelData
                width: corner || index < 2 ? reach : parent.width
                height: corner || index > 1 ? reach : parent.height
                x: modelData & Qt.RightEdge ? parent.width - width : 0
                y: modelData & Qt.BottomEdge ? parent.height - height : 0
                cursorShape: index < 2 ? Qt.SizeHorCursor : index < 4 ? Qt.SizeVerCursor : index < 6 ? Qt.SizeFDiagCursor : Qt.SizeBDiagCursor
                onPressed: bar.frame.startSystemResize(modelData)
            }
        }
    }
}
