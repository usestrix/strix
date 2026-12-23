import QtQuick
import QtQuick.Layouts

StepPanel {
    id: step
    required property var page
    readonly property var texts: page.texts
    readonly property var defaults: page.defaults
    readonly property var targets: page.lines(targets_.text)
    property bool hardScope: defaults.hard_scope
    readonly property var allow: page.lines(allow_.text)
    readonly property var passage: page.lines(passage_.text)

    number: 2
    title: texts.targets_step
    done: targets.length > 0
    doneText: texts.done
    Component.onCompleted: {
        targets_.text = defaults.targets.join("\n");
        allow_.text = defaults.scope_allow.join("\n");
        passage_.text = defaults.scope_passage.join("\n");
    }

    ColumnLayout {
        enabled: !step.page.launching
        opacity: enabled ? 1 : 0.6
        spacing: 12
        Layout.fillWidth: true
        Labeled {
            label: step.texts.targets
            AmberArea { id: targets_; objectName: "targets"; rows: 3; placeholderText: step.texts.targets_example.join("\n"); Accessible.name: step.texts.targets }
        }
        Hint { text: step.texts.only_allowed }
        Choice { objectName: "hardScope"; text: step.texts.hard_scope; hint: step.texts.hard_scope_hint; chosen: step.hardScope; onClicked: step.hardScope = !step.hardScope }
        GridLayout {
            visible: step.hardScope
            columns: step.width >= 520 ? 2 : 1
            columnSpacing: 12
            rowSpacing: 12
            uniformCellWidths: true
            Layout.fillWidth: true
            Labeled {
                label: step.texts.allow
                AmberArea { id: allow_; objectName: "allow"; placeholderText: step.texts.allow_example; Accessible.name: step.texts.allow }
            }
            Labeled {
                label: step.texts.passage
                AmberArea { id: passage_; objectName: "passage"; placeholderText: step.texts.passage_example; Accessible.name: step.texts.passage }
            }
        }
    }
}
