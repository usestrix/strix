import QtQuick
import QtQuick.Layouts

StepPanel {
    id: panel
    required property var page
    readonly property var texts: page.texts
    property alias name: name_.text
    property alias budget: budget_.text
    property string mode: page.defaults.scan_mode
    property bool flat: false

    Component.onCompleted: budget_.text = page.defaults.max_budget_usd ?? ""

    ColumnLayout {
        enabled: !panel.page.launching
        opacity: enabled ? 1 : 0.6
        spacing: 12
        Layout.fillWidth: true
        Labeled {
            label: panel.texts.name
            AmberField { id: name_; objectName: "scanName"; maximumLength: 100; placeholderText: panel.texts.name_example; Accessible.name: panel.texts.name; Layout.fillWidth: true }
        }
        GridLayout {
            columns: panel.flat ? 3 : 1
            columnSpacing: 8
            rowSpacing: 8
            uniformCellWidths: !panel.flat
            Layout.fillWidth: true
            Accessible.role: Accessible.Grouping
            Accessible.name: panel.texts.depth
            Repeater {
                id: depths
                model: panel.page.app.startTexts.depths
                Choice {
                    required property var modelData
                    required property int index
                    function go(step) {
                        const next = depths.itemAt((index + step + depths.count) % depths.count);
                        next.clicked();
                        next.forceActiveFocus(Qt.TabFocusReason);
                    }
                    objectName: "depth-" + modelData.name
                    radio: true
                    text: modelData.name[0].toUpperCase() + modelData.name.slice(1)
                    hint: panel.flat ? "" : modelData.hint
                    chosen: panel.mode === modelData.name
                    activeFocusOnTab: chosen
                    onClicked: panel.mode = modelData.name
                    Keys.onDownPressed: go(1)
                    Keys.onRightPressed: go(1)
                    Keys.onUpPressed: go(-1)
                    Keys.onLeftPressed: go(-1)
                }
            }
        }
        Labeled {
            label: panel.texts.budget
            AmberField { id: budget_; objectName: "budget"; placeholderText: panel.texts.no_limit; invalid: panel.page.check?.budget_ok === false; Accessible.name: panel.texts.budget; Layout.fillWidth: true }
        }
    }
    AmberButton {
        objectName: "start"
        primary: true
        busy: panel.page.launching
        sign: "play"
        text: panel.page.launching ? panel.texts.preparing : panel.texts.start
        enabled: panel.page.launching || (!!panel.page.check && !panel.page.missing.length)
        Layout.fillWidth: true
        onClicked: panel.page.start()
    }
    Hint { objectName: "missing"; visible: panel.page.idle && panel.page.missing.length > 0; text: panel.page.fill(panel.texts.still_to_do, { steps: panel.page.missing.join(", ") }) }
    Problem { text: panel.page.checkProblem }
    Problem { objectName: "launchProblem"; text: panel.page.failure("launching", true) }
}
