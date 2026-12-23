import QtQuick
import QtQuick.Layouts

PlainText {
    visible: !!text
    color: Theme.red
    wrapMode: Text.Wrap
    Layout.fillWidth: true
    Accessible.role: Accessible.AlertMessage
}
