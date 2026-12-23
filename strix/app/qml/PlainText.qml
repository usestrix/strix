import QtQuick

// The only place that may use Text: by default it reads markup, and a text of the target
// could then load an image. A test forbids Text everywhere else.
Text {
    textFormat: Text.PlainText
    color: Theme.text
    font.pixelSize: 15
    lineHeight: 1.18
    Accessible.role: Accessible.StaticText
    Accessible.name: text
}
