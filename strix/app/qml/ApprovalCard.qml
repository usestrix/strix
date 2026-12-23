import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// One request of an agent. The next one takes its place, so everything here starts over then.
FocusScope {
    id: box
    required property var app
    required property string mono
    readonly property var card: app.card
    readonly property bool locked: !!card.answered || !app.mayDecide
    property bool seen: false
    property bool ownNote: false
    // A question in front of the window keeps the focus.
    property bool behind: false

    implicitHeight: content.implicitHeight + 28

    function look() {
        // The size of the text follows a moment after the text.
        if (!box.card.key || action.contentHeight <= 0) return;
        if (scroll.contentY + scroll.height >= scroll.contentHeight - 4) {
            seen = true;
            app.seen(card.key);
        }
    }
    function restart() {
        seen = false;
        ownNote = false;
        note.text = "";
        scroll.contentY = 0;
        // Not on a button: a key meant for the last card must not answer this one. The scope
        // itself would give the focus back to the button that had it.
        nobody.focus = true;
        if (!box.behind) nobody.forceActiveFocus();
        Qt.callLater(look);
    }
    property string key: card.key || ""
    onKeyChanged: restart()

    Item { id: nobody; focus: true }
    Rectangle {
        anchors.fill: parent
        radius: 12
        color: Theme.card
        border.color: Theme.amber
    }
    ColumnLayout {
        id: content
        x: 16
        y: 14
        width: parent.width - 32
        spacing: 10
        opacity: box.card.answered ? 0.6 : 1

        RowLayout {
            spacing: 10
            Icon { name: "shield-alert"; tone: Theme.amber; size: 18 }
            PlainText { text: box.card.agent || ""; font.weight: Font.DemiBold; elide: Text.ElideRight; Layout.maximumWidth: 320 }
            PlainText { text: box.card.title || ""; wrapMode: Text.Wrap; Layout.fillWidth: true; Layout.leftMargin: -5 }
            PlainText { text: box.app.timeLeft; color: Theme.muted; font.pixelSize: 13 }
        }
        PlainText { visible: !!box.card.reason; text: "Risk check: " + (box.card.reason || ""); color: Theme.faint; font.pixelSize: 13; wrapMode: Text.Wrap; Layout.fillWidth: true }
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: Math.min(action.implicitHeight, 220) + 20
            radius: 8
            color: Theme.bg
            Flickable {
                id: scroll
                objectName: "action"
                anchors { fill: parent; margins: 10; rightMargin: 4 }
                clip: true
                contentWidth: width
                contentHeight: action.implicitHeight
                boundsBehavior: Flickable.StopAtBounds
                activeFocusOnTab: contentHeight > height
                Accessible.name: "Action"
                Keys.onDownPressed: contentY = Math.min(contentHeight - height, contentY + 40)
                Keys.onUpPressed: contentY = Math.max(0, contentY - 40)
                onContentYChanged: box.look()
                onContentHeightChanged: Qt.callLater(box.look)
                onHeightChanged: Qt.callLater(box.look)
                ScrollBar.vertical: ScrollBar { policy: scroll.contentHeight > scroll.height ? ScrollBar.AlwaysOn : ScrollBar.AlwaysOff }
                PlainText {
                    id: action
                    width: scroll.width - 14
                    text: box.card.summary || ""
                    font { family: box.mono; pixelSize: 13 }
                    wrapMode: Text.WrapAnywhere
                }
            }
        }
        PlainText {
            visible: !!box.card.truncated
            text: box.card.first ? "This action is too long to show in full, so it can only be blocked here." : "Shown in full when it is next in line. Until then it can only be blocked."
            color: Theme.faint
            font.pixelSize: 13
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
        PlainText { visible: !box.card.truncated && !box.seen; text: "There is more. Scroll to the end of the action to allow it."; color: Theme.amber; font.pixelSize: 13 }
        PlainText { visible: !!box.app.cardProblem; text: box.app.cardProblem; color: Theme.red; wrapMode: Text.Wrap; Layout.fillWidth: true }
        Flow {
            Layout.fillWidth: true
            spacing: 8
            AmberButton { objectName: "allow"; visible: !box.card.truncated; primary: true; text: box.card.allow || ""; enabled: !box.locked && box.seen; onClicked: box.app.decide(true, "") }
            AmberButton { objectName: "block"; text: "Block"; enabled: !box.locked; onClicked: box.app.decide(false, "") }
            PlainText { text: "Block and suggest:"; color: Theme.faint; font.pixelSize: 13; height: 36; verticalAlignment: Text.AlignVCenter; leftPadding: 8 }
            Repeater {
                model: box.card.presets || []
                AmberButton {
                    required property var modelData
                    required property int index
                    objectName: "preset" + index
                    y: 5
                    chip: true
                    topPadding: 8
                    bottomPadding: 8
                    text: modelData.label
                    tip: modelData.note
                    enabled: !box.locked
                    onClicked: box.app.decide(false, modelData.note)
                }
            }
            AmberButton { objectName: "ownNote"; chip: true; topPadding: 8; bottomPadding: 8; text: "Own note…"; chosen: box.ownNote; onClicked: { box.ownNote = !box.ownNote; if (box.ownNote) note.forceActiveFocus(); } }
        }
        RowLayout {
            visible: box.ownNote
            spacing: 8
            AmberField { id: note; objectName: "note"; maximumLength: 500; placeholderText: "What should the agent do instead?"; Layout.fillWidth: true; onAccepted: send.click() }
            AmberButton { id: send; objectName: "sendNote"; text: "Block with note"; enabled: !box.locked && !!note.text.trim(); onClicked: box.app.decide(false, note.text.trim()) }
        }
    }
}
