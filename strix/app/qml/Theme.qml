pragma Singleton
import QtQuick

// The colours of :root in gui.css, held together by a test.
QtObject {
    readonly property color bg: "#14120e"
    readonly property color card: "#1f1b14"
    readonly property color raised: "#2a241a"
    readonly property color line: "#3b3427"
    readonly property color text: "#f6ecd6"
    readonly property color muted: "#c9bda3"
    readonly property color faint: "#a59878"
    readonly property color amber: "#f4a91c"
    readonly property color red: "#f09595"
    readonly property color orange: "#f0a068"
    readonly property color blue: "#9dbdf0"
    readonly property color green: "#a8cf8e"
    readonly property var severity: ({ critical: "#e24b4a", high: red, medium: orange, low: amber, info: blue })
}
