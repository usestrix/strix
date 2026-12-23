import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

// Sets up a scan, like Setup.tsx of the web page. What is typed stays in the fields until it is
// sent; there is one copy of a key, and it goes when the page does.
Item {
    id: page
    required property var app
    required property string mono
    required property Flickable viewport
    readonly property var texts: app.startTexts.start
    readonly property var setup: app.setup
    readonly property bool idle: setup.phase === "idle"
    readonly property bool launching: setup.phase === "launching"
    property var defaults: null
    property string defaultsProblem
    property bool asking: false

    // Of the scan process: what is still missing. The launch asks once more.
    property var check: null
    property string checkedFor
    property string checkProblem
    readonly property var missing: check ? check.missing : []
    readonly property string verifiedKey: JSON.stringify(setup.verified || null)
    // Right after a test, before the answer: the fields are the ones that were tested.
    readonly property bool ready: !!setup.verified && (checkedFor === verifiedKey ? !!check && check.tested : true)

    property string problem
    property string problemAt: "connecting"
    property var waiting: ({})
    property bool starting: false

    function fill(text, values) { return text.replace(/\{(\w+)\}/g, (marker, name) => String(values[name] ?? marker)); }
    function lines(text) { return text.split("\n").map(line => line.trim()).filter(Boolean); }
    function say(at, text) {
        problemAt = at;
        problem = text;
    }
    // A command that was refused, or a step that failed later.
    function failure(at, current) {
        if (problemAt === at && problem) return problem;
        return idle && current && setup.failed_step === at ? setup.error : "";
    }
    function send(command, payload, done, failed) {
        waiting[app.request(command, JSON.stringify(payload))] = { done, failed };
    }
    Connections {
        target: page.app
        function onAnswered(number, error, result) {
            const answer = page.waiting[number];
            if (!answer) return;
            delete page.waiting[number];
            if (error) answer.failed(error);
            else answer.done(JSON.parse(result));
        }
    }

    function askDefaults() {
        if (defaults || asking || !app.view.connected) return;
        asking = true;
        defaultsProblem = "";
        send("setup.defaults", {}, given => { defaults = given; }, reason => {
            asking = false;
            defaultsProblem = reason;
        });
    }
    readonly property bool connected: app.view.connected
    onConnectedChanged: askDefaults()
    Component.onCompleted: askDefaults()

    implicitHeight: form.item ? form.item.implicitHeight : failed.implicitHeight
    Problem { id: failed; text: page.defaultsProblem; width: parent.width }

    function start() { if (form.item) form.item.start(); }

    // Made once the defaults are known, so that they fill the fields only once.
    Repeater {
        id: form
        property Item item: null
        model: page.defaults ? 1 : 0
        onItemAdded: (index, added) => item = added
        onItemRemoved: item = null
        Item {
            id: sheet
            readonly property bool wide: width >= 860
            readonly property int side: wide ? 320 : width
            readonly property var question: ({
                connection: model.connection,
                key_typed: model.keyTyped,
                budget: panel.budget,
                stored: false,
                spent: 0,
                targets: targets.targets.slice(0, 1),
                rate_limit: "",
                accounts: [],
                secrets: []
            })
            readonly property string asked: JSON.stringify([question, page.setup.verified || null, page.connected])
            onAskedChanged: if (page.connected) soon.restart()
            Component.onCompleted: ask(() => {})

            function ask(then) {
                const key = asked;
                const verified = page.verifiedKey;
                page.send("setup.check", question, check => {
                    if (key === asked) {
                        page.check = check;
                        page.checkedFor = verified;
                        page.checkProblem = "";
                    }
                    then(check);
                }, reason => {
                    if (key === asked && page.connected) page.checkProblem = reason;
                    then(null, reason);
                });
            }
            Timer { id: soon; interval: 80; onTriggered: sheet.ask(() => {}) }

            function start() {
                if (!page.idle || page.starting || !page.check || page.missing.length || !page.setup.verified) return;
                page.starting = true;
                page.say("launching", "");
                const budget = panel.budget.trim();
                // Without the fields of the options, those of the command line are used.
                const scan = {
                    connection: page.setup.verified,
                    folder: page.app.view.folder,
                    name: panel.name.trim(),
                    targets: targets.targets,
                    hard_scope: targets.hardScope,
                    scope_allow: targets.allow,
                    scope_passage: targets.passage,
                    auth_profiles: [],
                    brief: null,
                    scan_mode: panel.mode,
                    max_budget_usd: budget ? Number(budget) : null
                };
                // Asked again, because the last answer can be older than the last key press.
                ask((now, reason) => {
                    if (!now || now.missing.length) {
                        page.starting = false;
                        if (reason) page.say("launching", reason);
                        return;
                    }
                    page.send("setup.launch", scan, () => { page.starting = false; }, refused => {
                        page.starting = false;
                        page.say("launching", refused);
                    });
                });
            }

            width: Math.min(page.width, 1520)
            x: (page.width - width) / 2
            implicitHeight: wide ? Math.max(steps.implicitHeight, panel.implicitHeight) : steps.implicitHeight + 14 + panel.implicitHeight
            height: implicitHeight

            ColumnLayout {
                id: steps
                width: sheet.wide ? sheet.width - sheet.side - 14 : sheet.width
                spacing: 14
                FolderBar { page: page_.it; Layout.fillWidth: true }
                ModelStep { id: model; page: page_.it; Layout.fillWidth: true }
                TargetStep { id: targets; page: page_.it; Layout.fillWidth: true }
                StepPanel {
                    Layout.fillWidth: true
                    Hint { text: "Test accounts, the brief and the other options are in the browser for now. What you gave on the command line is used here too." }
                    AmberButton { text: "Open the start page"; sign: "globe"; onClicked: page.app.openInBrowser() }
                }
            }
            LaunchPanel {
                id: panel
                page: page_.it
                flat: sheet.wide && page.viewport.height < 560
                width: sheet.side
                x: sheet.width - width
                // Stays in view beside the steps, without a scroll bar of its own.
                y: sheet.wide ? Math.max(0, Math.min(page.viewport.contentY + 14 - page.y - page.parent.y, sheet.height - implicitHeight)) : steps.implicitHeight + 14
            }
            QtObject { id: page_; readonly property var it: page }
        }
    }
}
