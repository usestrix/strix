import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

ApplicationWindow {
    id: window
    required property var app
    required property string mono
    required property bool ownFrame
    readonly property var view: app.view
    readonly property bool asks: !!app.card.id
    readonly property bool wide: width >= 1120

    width: 1180
    height: 760
    minimumWidth: 640
    minimumHeight: 480
    title: asks ? "Approval needed · amberowl" : view.signIn ? "Sign-in needed · amberowl" : "amberowl"
    color: Theme.bg
    flags: ownFrame ? Qt.Window | Qt.FramelessWindowHint : Qt.Window

    // Brings the window to mind in the dock or task bar, without taking the focus.
    onAsksChanged: if (asks && !active) alert(0)
    onClosing: event => {
        if (view.over) {
            app.quit();
            return;
        }
        event.accepted = false;
        leave.open();
    }
    Question {
        id: leave
        objectName: "leave"
        text: window.view.setup ? "Quit amberowl? What you typed on the start page is lost." : "Stop the scan and quit amberowl?"
        yes: window.view.setup ? "Quit" : "Stop and quit"
        onAgreed: window.app.quit()
    }
    // The keyboard can move on to a field that is out of view.
    function reveal() {
        const item = activeFocusItem;
        if (!item || !view.setup) return;
        let above = item.parent;
        while (above && above !== page.contentItem) above = above.parent;
        if (!above) return;
        const tall = item.height > page.height - 40;
        const part = tall && item.cursorRectangle ? item.cursorRectangle : Qt.rect(0, 0, item.width, item.height);
        if (tall && !item.cursorRectangle) return;
        const top = item.mapToItem(page.contentItem, 0, part.y).y;
        if (top < page.contentY + 20) page.contentY = Math.max(0, top - 20);
        else if (top + part.height > page.contentY + page.height - 20) page.contentY = Math.min(page.contentHeight - page.height, top + part.height + 20 - page.height);
    }
    onActiveFocusItemChanged: reveal()
    Connections { target: window.activeFocusItem; ignoreUnknownSignals: true; function onCursorRectangleChanged() { Qt.callLater(window.reveal); } }
    HoverHandler { onPointChanged: owl.pointer = point.scenePosition }

    component Facts: Row {
        spacing: 28
        Repeater {
            model: window.view.facts
            Column {
                required property var modelData
                PlainText { text: parent.modelData.name; color: Theme.faint; font.pixelSize: 12 }
                PlainText { text: parent.modelData.value; width: Math.min(implicitWidth, window.wide ? 230 : 150); elide: Text.ElideRight }
            }
        }
    }
    header: Column {
      TitleBar { objectName: "titleBar"; visible: window.ownFrame; width: parent.width; frame: window }
      Item {
        width: parent.width
        implicitHeight: narrowFacts.visible ? 113 : 65
        Facts { id: narrowFacts; visible: !window.wide && window.view.facts.length > 0; x: 20; y: 62 }
        RowLayout {
            anchors { left: parent.left; right: parent.right; leftMargin: 20; rightMargin: 20 }
            height: 64
            spacing: 14
            Owl { id: owl; mood: window.view.mood }
            Column {
                Row {
                    PlainText { text: "amber"; font { pixelSize: 21; weight: Font.DemiBold } }
                    PlainText { text: "owl"; color: Theme.amber; font { pixelSize: 21; weight: Font.DemiBold } }
                }
                PlainText { objectName: "status"; text: window.view.status; color: Theme.muted; font.pixelSize: 13 }
            }
            Item { Layout.fillWidth: true }
            Facts { visible: window.wide; Layout.rightMargin: 14 }
            AmberButton { text: "Open in browser"; sign: "globe"; enabled: window.view.connected; onClicked: window.app.openInBrowser() }
            AmberButton { objectName: "quit"; text: "Quit"; sign: "power"; danger: true; onClicked: window.close() }
        }
        Rectangle { anchors.bottom: parent.bottom; width: parent.width; height: 1; color: Theme.line }
      }
    }

    // Scrolls over the full width, so the scroll bar is at the edge of the window.
    Flickable {
        id: page
        clip: true
        anchors { fill: parent; rightMargin: window.ownFrame ? 5 : 0 } // The edge to pull at.
        contentWidth: width
        contentHeight: column.implicitHeight + 34
        boundsBehavior: Flickable.StopAtBounds
        ScrollBar.vertical: ScrollBar { policy: page.contentHeight > page.height ? ScrollBar.AsNeeded : ScrollBar.AlwaysOff }

        ColumnLayout {
            id: column
            x: 20
            y: 14
            width: parent.width - 40
            spacing: 10

            ApprovalCard { visible: window.asks; app: window.app; mono: window.mono; behind: leave.visible; Layout.fillWidth: true }
            Repeater {
                model: window.app.queue
                AbstractButton {
                    id: waiting
                    required property var modelData
                    Layout.fillWidth: true
                    padding: 14
                    topPadding: 8
                    bottomPadding: 8
                    hoverEnabled: true
                    Accessible.name: modelData.agent + ": " + modelData.summary
                    onClicked: window.app.choose(modelData.id)
                    background: Rectangle { radius: 8; color: Theme.card; border.color: waiting.hovered || waiting.visualFocus ? Theme.amber : Theme.line }
                    contentItem: RowLayout {
                        spacing: 12
                        PlainText { text: waiting.modelData.agent; font.weight: Font.DemiBold; elide: Text.ElideRight; Layout.maximumWidth: 220 }
                        PlainText { text: waiting.modelData.summary; color: Theme.muted; font { family: window.mono; pixelSize: 13 } maximumLineCount: 1; elide: Text.ElideRight; Layout.fillWidth: true }
                    }
                }
            }
            PlainText { visible: window.view.more > 0; text: window.view.more + " " + window.app.texts.more; color: Theme.faint; font.pixelSize: 13 }
            PlainText { objectName: "lostAnswer"; visible: !!text; text: window.app.lostAnswer; color: Theme.red; wrapMode: Text.Wrap; Layout.fillWidth: true }
            Repeater {
                model: window.view.errors
                PlainText { required property string modelData; text: modelData; color: Theme.red; wrapMode: Text.Wrap; Layout.fillWidth: true }
            }

            PlainText {
                visible: window.app.browserMissing
                text: "This computer has no browser that opens links. Install one, then start amberowl again. The scan goes on."
                color: Theme.red
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }

            Rectangle {
                visible: !!window.view.signIn
                Layout.fillWidth: true
                implicitHeight: elsewhere.implicitHeight + 32
                radius: 12
                color: Theme.card
                border.color: Theme.amber
                ColumnLayout {
                    id: elsewhere
                    x: 16
                    y: 16
                    width: parent.width - 32
                    spacing: 12
                    RowLayout {
                        spacing: 10
                        Icon { name: "key-round"; tone: Theme.amber; size: 18 }
                        PlainText { text: "Your sign-in to the model is missing or has expired. The scan is paused."; font.weight: Font.DemiBold; wrapMode: Text.Wrap; Layout.fillWidth: true }
                    }
                    PlainText {
                        text: "Sign in on the page in the browser. Every paused agent then continues with the step it was on."
                        color: Theme.faint
                        font.pixelSize: 13
                        wrapMode: Text.Wrap
                        Layout.fillWidth: true
                    }
                    AmberButton { primary: true; text: "Sign in in the browser"; sign: "globe"; onClicked: window.app.openInBrowser() }
                }
            }

            Repeater {
                model: window.view.setup ? 1 : 0
                StartPage { objectName: "startPage"; app: window.app; mono: window.mono; viewport: page; Layout.fillWidth: true }
            }

            GridLayout {
                visible: !window.view.setup && (window.view.connected || window.view.counts.agents > 0)
                Layout.fillWidth: true
                columns: width >= 700 ? 2 : 1
                columnSpacing: 14
                rowSpacing: 14
                uniformCellWidths: true

                component Panel: Rectangle {
                    id: panel
                    property string title
                    property string count
                    default property alias content: inside.data
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    implicitHeight: inside.implicitHeight + 77
                    radius: 12
                    color: Theme.card
                    border.color: Theme.line
                    RowLayout {
                        x: 16
                        width: parent.width - 32
                        height: 46
                        PlainText { text: panel.title; font.weight: Font.DemiBold; Layout.fillWidth: true }
                        PlainText { text: panel.count; color: Theme.muted }
                    }
                    Rectangle { y: 46; width: parent.width; height: 1; color: Theme.line }
                    ColumnLayout { id: inside; x: 16; y: 61; width: parent.width - 32; spacing: 12 }
                }
                Panel {
                    title: "Agents"
                    count: window.view.counts.agents
                    PlainText { text: window.view.counts.agents ? window.view.counts.running + " running now" : "The owl is waking up. The first agent appears here."; color: Theme.muted; wrapMode: Text.Wrap; Layout.fillWidth: true }
                    PlainText { text: "Their activity and the chat are in the browser for now."; color: Theme.faint; font.pixelSize: 13; wrapMode: Text.Wrap; Layout.fillWidth: true }
                }
                Panel {
                    title: "Findings"
                    count: window.view.counts.findings
                    Row {
                        id: bar
                        visible: window.view.counts.findings > 0
                        Layout.fillWidth: true
                        spacing: 3
                        Repeater {
                            model: window.view.counts.severities
                            Rectangle {
                                required property var modelData
                                width: (bar.width - 3 * (window.view.counts.severities.length - 1)) * modelData.count / window.view.counts.findings
                                height: 6
                                radius: 3
                                color: Theme.severity[modelData.name]
                            }
                        }
                    }
                    Flow {
                        visible: window.view.counts.findings > 0
                        Layout.fillWidth: true
                        spacing: 14
                        Repeater {
                            model: window.view.counts.severities
                            PlainText { required property var modelData; text: modelData.count + " " + modelData.name; color: Theme.severity[modelData.name] }
                        }
                    }
                    PlainText { visible: !window.view.counts.findings; text: "Nothing found yet."; color: Theme.muted }
                    PlainText { text: "The details are in the browser for now."; color: Theme.faint; font.pixelSize: 13; wrapMode: Text.Wrap; Layout.fillWidth: true }
                }
            }
        }
    }
}
