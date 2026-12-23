import QtQuick
import QtQuick.Layouts

ColumnLayout {
    id: labeled
    property string label
    spacing: 5
    Layout.fillWidth: true
    Layout.alignment: Qt.AlignTop
    PlainText { text: labeled.label; color: Theme.muted; font.pixelSize: 13; elide: Text.ElideRight; Layout.fillWidth: true; Accessible.ignored: true }
}
