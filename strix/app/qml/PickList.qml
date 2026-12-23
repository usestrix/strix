import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// The list that opens below a field: entries with value, title, detail and group.
Popup {
    id: popup
    property var entries: []
    property string value
    signal chosen(string value)

    y: parent ? parent.height + 4 : 0
    width: parent ? parent.width : 300
    height: Math.min(list.contentHeight + 12, 320)
    margins: 8 // Moves it back into the window near an edge.
    padding: 6
    focus: true
    onAboutToShow: list.currentIndex = Math.max(0, entries.findIndex(entry => entry.value === value))
    onOpened: list.positionViewAtIndex(list.currentIndex, ListView.Contain)
    background: Rectangle { radius: 8; color: Theme.raised; border.color: Theme.line }
    function take(entry) {
        if (!entry) return;
        close();
        chosen(entry.value);
    }
    contentItem: ListView {
        id: list
        objectName: "entries"
        clip: true
        focus: true
        model: popup.entries
        keyNavigationEnabled: true
        boundsBehavior: Flickable.StopAtBounds
        ScrollBar.vertical: ScrollBar {}
        Keys.onReturnPressed: popup.take(popup.entries[currentIndex])
        Keys.onEnterPressed: popup.take(popup.entries[currentIndex])
        section.property: "modelData.group"
        delegate: AbstractButton {
            id: entry
            required property var modelData
            required property int index
            readonly property bool first: !!modelData.group && (index === 0 || popup.entries[index - 1].group !== modelData.group)
            width: ListView.view.width
            padding: 6
            leftPadding: 10
            rightPadding: 10
            hoverEnabled: true
            focusPolicy: Qt.NoFocus
            Accessible.role: Accessible.ListItem
            Accessible.name: modelData.title + (modelData.detail ? ", " + modelData.detail : "")
            onHoveredChanged: if (hovered) list.currentIndex = index
            onClicked: popup.take(modelData)
            background: Rectangle { radius: 6; color: entry.index === list.currentIndex ? Theme.card : "transparent" }
            contentItem: ColumnLayout {
                spacing: 0
                PlainText { visible: entry.first; text: entry.modelData.group || ""; color: Theme.amber; font.pixelSize: 12; Layout.bottomMargin: 4 }
                PlainText { text: entry.modelData.title; Accessible.ignored: true; elide: Text.ElideRight; Layout.fillWidth: true }
                PlainText { visible: !!entry.modelData.detail; text: entry.modelData.detail || ""; Accessible.ignored: true; color: Theme.faint; font.pixelSize: 12; elide: Text.ElideMiddle; Layout.fillWidth: true }
            }
        }
    }
}
