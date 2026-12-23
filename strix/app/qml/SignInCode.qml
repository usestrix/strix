import QtQuick
import QtQuick.Layouts

// Where to sign in when no browser opened, and the code that the page there has to show.
ColumnLayout {
    id: sign
    required property var texts
    required property string mono
    property var place: null
    property bool aws: false
    readonly property string code: place ? place.code : ""
    spacing: 8
    Layout.fillWidth: true
    RowLayout {
        visible: !!sign.code
        spacing: 6
        PlainText { text: sign.texts.check_code }
        PlainText { text: sign.code; font.weight: Font.DemiBold }
    }
    Hint { text: sign.code ? sign.texts.copy_address : sign.texts.copy_address_here }
    AmberArea {
        rows: 1
        readOnly: true
        text: sign.place ? sign.place.url : ""
        color: Theme.muted
        font { family: sign.mono; pixelSize: 13 }
        Accessible.name: sign.code ? sign.texts.copy_address : sign.texts.copy_address_here
    }
    Hint { visible: sign.aws && !sign.code; text: sign.texts.other_computer }
}
