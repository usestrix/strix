import QtQuick

Item {
    id: icon
    property string name
    property color tone: Theme.text
    property int size: 15
    implicitWidth: size
    implicitHeight: size
    Image {
        anchors.fill: parent
        visible: !!icon.name
        source: icon.name ? "image://icons/" + icon.name + "/" + icon.tone.toString().slice(1) : ""
        sourceSize: Qt.size(icon.size * 3, icon.size * 3)
        mipmap: true
    }
}
