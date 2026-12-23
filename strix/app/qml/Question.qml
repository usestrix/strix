import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

Popup {
    id: popup
    property string text
    property string yes
    signal agreed

    anchors.centerIn: Overlay.overlay
    width: Math.min(440, parent ? parent.width - 40 : 440)
    padding: 20
    modal: true
    focus: true
    onOpened: no.forceActiveFocus()
    Overlay.modal: Rectangle { color: "#99000000" }
    background: Rectangle { radius: 12; color: Theme.card; border.color: Theme.line }
    contentItem: ColumnLayout {
        spacing: 18
        PlainText { text: popup.text; wrapMode: Text.Wrap; Layout.fillWidth: true }
        RowLayout {
            Layout.alignment: Qt.AlignRight
            spacing: 8
            AmberButton { id: no; objectName: "cancel"; text: "Cancel"; onClicked: popup.close() }
            AmberButton { objectName: "agree"; text: popup.yes; danger: true; onClicked: { popup.close(); popup.agreed(); } }
        }
    }
}
