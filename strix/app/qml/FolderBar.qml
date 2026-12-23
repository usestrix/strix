import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// The folder that scans are read from and stored in. It can only change before a scan starts.
StepPanel {
    id: bar
    required property var page
    readonly property var texts: page.texts
    readonly property string folder: page.app.view.folder
    readonly property bool locked: !page.idle
    onLockedChanged: if (locked) chooser.close()

    RowLayout {
        Layout.fillWidth: true
        spacing: 12
        Icon { name: "folder"; tone: Theme.amber; size: 18 }
        ColumnLayout {
            spacing: 0
            PlainText { text: bar.texts.folder; color: Theme.faint; font.pixelSize: 13 }
            PlainText { objectName: "folder"; visible: !!bar.folder; text: bar.folder; font.weight: Font.DemiBold; elide: Text.ElideMiddle; Layout.fillWidth: true }
            Problem { text: bar.folder ? "" : bar.texts.folder_gone }
        }
        AmberButton { objectName: "changeFolder"; visible: !bar.locked; text: bar.texts.change_folder; onClicked: chooser.open() }
    }

    Popup {
        id: chooser
        property var place: null
        property string problem
        property int asked: 0

        function look(path) {
            const request = ++asked;
            problem = "";
            bar.page.send("folder.list", { path }, found => {
                if (request !== asked) return;
                place = found;
                path_.text = found.folder;
                rows.positionViewAtBeginning();
                rows.currentIndex = 0;
            }, reason => { if (request === asked) problem = reason; });
        }
        function use(path, created) {
            problem = "";
            bar.page.send("folder.open", { path, new_folder: created }, () => close(), reason => { problem = reason; });
        }
        function count(scans) {
            return scans === 1 ? bar.texts.one_scan : scans ? bar.page.fill(bar.texts.scans, { count: scans }) : bar.texts.no_scans;
        }

        parent: Overlay.overlay
        anchors.centerIn: parent
        width: Math.min(620, parent ? parent.width - 40 : 620)
        height: Math.min(620, parent ? parent.height - 40 : 620)
        padding: 0
        modal: true
        focus: true
        onAboutToShow: {
            name_.clear();
            place = null;
            path_.text = bar.folder;
            look(bar.folder);
        }
        onOpened: path_.forceActiveFocus()
        Overlay.modal: Rectangle { color: "#99000000" }
        background: Rectangle { radius: 12; color: Theme.card; border.color: Theme.line }
        contentItem: ColumnLayout {
            spacing: 0
            RowLayout {
                Layout.margins: 12
                Layout.leftMargin: 16
                PlainText { text: bar.texts.choose_folder; font.weight: Font.DemiBold; Layout.fillWidth: true; Accessible.role: Accessible.Heading }
                AmberButton { objectName: "closeFolders"; chip: true; sign: "x"; text: bar.texts.close; onClicked: chooser.close() }
            }
            Rectangle { Layout.fillWidth: true; implicitHeight: 1; color: Theme.line }
            RowLayout {
                Layout.margins: 16
                Layout.bottomMargin: 8
                spacing: 8
                AmberField { id: path_; objectName: "folderPath"; Layout.fillWidth: true; Accessible.name: bar.texts.folder_path; onAccepted: if (text.trim()) chooser.look(text.trim()) }
                AmberButton { text: bar.texts.go; enabled: !!path_.text.trim(); onClicked: chooser.look(path_.text.trim()) }
            }
            Problem { text: chooser.problem; Layout.leftMargin: 16; Layout.rightMargin: 16 }
            ListView {
                id: rows
                objectName: "folders"
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.leftMargin: 8
                Layout.rightMargin: 8
                clip: true
                activeFocusOnTab: true
                keyNavigationEnabled: true
                boundsBehavior: Flickable.StopAtBounds
                ScrollBar.vertical: ScrollBar {}
                model: chooser.place ? (chooser.place.parent ? [{ name: "", path: chooser.place.parent }] : []).concat(chooser.place.folders) : []
                Keys.onReturnPressed: if (currentItem) currentItem.clicked()
                Keys.onEnterPressed: if (currentItem) currentItem.clicked()
                delegate: AbstractButton {
                    id: row
                    required property var modelData
                    required property int index
                    width: ListView.view.width
                    padding: 8
                    hoverEnabled: true
                    focusPolicy: Qt.NoFocus
                    text: modelData.name || bar.texts.level_up
                    Accessible.role: Accessible.ListItem
                    Accessible.name: text
                    onClicked: {
                        rows.forceActiveFocus();
                        chooser.look(modelData.path);
                    }
                    background: Rectangle { radius: 8; color: row.hovered || (rows.activeFocus && row.ListView.isCurrentItem) ? Theme.raised : "transparent" }
                    contentItem: RowLayout {
                        spacing: 8
                        Icon { name: row.modelData.name ? "folder" : "corner-left-up"; tone: Theme.faint }
                        PlainText { text: row.text; Accessible.ignored: true; elide: Text.ElideMiddle; Layout.fillWidth: true }
                    }
                }
            }
            Hint { visible: !chooser.problem && (!chooser.place || !chooser.place.folders.length); text: chooser.place ? bar.texts.no_folders : bar.texts.reading_folder; Layout.margins: 16 }
            Hint {
                visible: !!chooser.place && chooser.place.total > chooser.place.folders.length
                text: chooser.place ? bar.page.fill(bar.texts.first_folders, { shown: chooser.place.folders.length, total: chooser.place.total }) : ""
                Layout.margins: 16
            }
            Rectangle { Layout.fillWidth: true; implicitHeight: 1; color: Theme.line }
            RowLayout {
                visible: !!chooser.place
                Layout.margins: 16
                Layout.bottomMargin: 0
                spacing: 8
                AmberField { id: name_; objectName: "newFolder"; Layout.fillWidth: true; maximumLength: 255; placeholderText: bar.texts.new_folder; Accessible.name: bar.texts.new_folder_name; onAccepted: create.click() }
                AmberButton { id: create; text: bar.texts.create_folder; enabled: !!name_.text.trim(); onClicked: chooser.use(chooser.place.folder, name_.text.trim()) }
            }
            RowLayout {
                visible: !!chooser.place
                Layout.margins: 16
                spacing: 8
                Hint { text: chooser.place ? chooser.place.folder + " " + bar.page.fill(bar.texts.folder_has, { scans: chooser.count(chooser.place.scans) }) : "" }
                AmberButton { objectName: "useFolder"; primary: true; text: bar.texts.use_folder; onClicked: chooser.use(chooser.place.folder, "") }
            }
        }
    }
}
