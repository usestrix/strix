import QtQuick
import QtQuick.Layouts

StepPanel {
    id: step
    required property var page
    readonly property var texts: page.texts
    readonly property var defaults: page.defaults
    readonly property var setup: page.setup
    readonly property var verified: setup.verified || null
    readonly property string phase: setup.phase
    readonly property bool idle: page.idle
    readonly property bool ready: page.ready

    // The provider is chosen with a button and stays in front of the field. Empty for any other.
    property string prefix
    readonly property string model: model_.text.trim() ? prefix + model_.text.trim() : ""
    readonly property bool bedrock: (prefix || model).startsWith("bedrock/")
    readonly property bool chatgpt: (prefix || model).startsWith("chatgpt/")
    readonly property bool keyTyped: !chatgpt && !!key_.text
    readonly property var connection: ({
        model: model,
        api_base: chatgpt ? "" : base_.text.trim(),
        aws_profile: bedrock ? profile_.text.trim() : "",
        aws_region: bedrock ? region_.text.trim() : ""
    })
    readonly property string service: chatgpt ? "chatgpt" : bedrock && usesSso(profile_.text.trim()) ? "aws" : ""
    readonly property bool inChatgpt: setup.chatgpt_signed_in ?? defaults.chatgpt_signed_in
    // Signing out ends what was tested, or else what the fields name.
    readonly property var current: verified || { model: model || prefix, aws_profile: profile_.text.trim() }
    readonly property string leaving: current.model.startsWith("chatgpt/") ? (inChatgpt ? "chatgpt" : "")
        : current.model.startsWith("bedrock/") && usesSso(current.aws_profile) ? "aws"
        : verified || setup.has_key ? "key" : ""
    // A blank region means the one of the profile, for the list and for the scan.
    readonly property var offered: bedrock && setup.offered && setup.offered.aws_profile === connection.aws_profile
        && (!connection.aws_region || setup.offered.aws_region === connection.aws_region) ? setup.offered : null
    readonly property var test: setup.test || null
    // A result belongs to the model it was asked for, not to one entered since.
    readonly property bool testIsCurrent: phase === "connecting" || (!!test && test.model === model)

    // The key itself stays in its field. These say what it was typed for and whether it changed.
    property string keyFor
    property int keyRevision: 0
    property int testedRevision: -1
    property string phaseBefore: "idle"
    // Waits for the state of this sign-out: the one shown when it is accepted is still older.
    property bool forgetting: false

    function setModel(name) {
        const known = page.app.startTexts.providers.find(provider => name.startsWith(provider.prefix));
        prefix = known ? known.prefix : "";
        model_.text = name.slice(prefix.length);
    }
    function choose(wanted) {
        // The provider of the whole name that is already there: only its place changes.
        if (!prefix && wanted && model.startsWith(wanted)) setModel(model);
        else if (wanted !== prefix) {
            // Neither may reach another provider.
            key_.clear();
            base_.clear();
            model_.clear();
            prefix = wanted;
        }
        model_.forceActiveFocus();
    }
    function usesSso(name) { return defaults.aws_profiles.some(profile => profile.sso && profile.name === name); }
    // A name without a provider stands for itself: its key must not reach a named one.
    function provider(name) { return name.trim().split("/")[0]; }
    function listed(tools) {
        return offered.models.filter(model => model.tools === tools).map(model => ({
            value: model.id,
            title: model.name,
            detail: model.id.slice("bedrock/".length),
            group: tools ? texts.with_tools : texts.without_tools
        }));
    }
    function withKey() { return Object.assign({ api_key: chatgpt ? "" : key_.text }, connection); }
    function keyIsForAnother(at) {
        if (!keyTyped || !keyFor || keyFor === provider(prefix || model)) return false;
        key_.clear();
        page.say(at, page.fill(texts.key_for_other, { other: keyFor, wanted: provider(model) || texts.this_model }));
        return true;
    }
    function connect() {
        if (!idle || !model || keyIsForAnother("connecting")) return;
        testedRevision = keyRevision;
        page.say("connecting", "");
        page.send("setup.connect", withKey(), () => {}, reason => {
            testedRevision = -1;
            page.say("connecting", reason);
        });
    }
    function list() {
        if (!idle || keyIsForAnother("listing")) return;
        page.say("listing", "");
        page.send("setup.list_models", Object.assign(withKey(), { model: model || prefix }), () => {}, reason => page.say("listing", reason));
    }
    function signIn(code) {
        if (!idle) return;
        page.say("signing_in", "");
        page.send("setup.sign_in", { service, aws_profile: profile_.text.trim(), device_code: code }, () => {}, reason => page.say("signing_in", reason));
    }
    function signOut(what, profile) {
        key_.clear();
        // The button can go away or change its meaning.
        model_.forceActiveFocus();
        page.say("signing_out", "");
        page.send("setup.sign_out", { service: what, aws_profile: profile }, () => {
            forgetting = what === "key";
        }, reason => page.say("signing_out", reason));
    }
    function forgot() {
        if (!forgetting || setup.phase !== "idle") return;
        forgetting = false;
        if (setup.failed_step === "signing_out") return;
        model_.clear();
        base_.clear();
    }
    function useTested() {
        setModel(verified.model);
        base_.text = verified.api_base;
        profile_.text = verified.aws_profile;
        region_.text = verified.aws_region;
        key_.clear();
        model_.forceActiveFocus();
    }

    // The scan keeps the key once a test has passed. Until then it stays here to be corrected.
    onSetupChanged: {
        // Read from the new state: what is worked out from it may still be the old one here.
        if (testedRevision >= 0 && phaseBefore !== "idle" && setup.phase === "idle") {
            if (setup.test && setup.test.answer !== undefined && testedRevision === keyRevision) key_.clear();
            testedRevision = -1;
        }
        phaseBefore = setup.phase;
        forgot();
    }
    Component.onCompleted: {
        setModel(defaults.model);
        base_.text = defaults.api_base;
        profile_.text = defaults.aws_profile;
        region_.text = defaults.aws_region;
        phaseBefore = phase;
    }

    number: 1
    title: texts.model_step
    done: ready
    doneText: texts.done

    Rectangle {
        visible: !!step.verified
        Layout.fillWidth: true
        implicitHeight: tested.implicitHeight + 20
        radius: 8
        color: step.ready ? Theme.raised : "transparent"
        border.color: step.ready ? Theme.amber : Theme.line
        RowLayout {
            id: tested
            x: 12
            y: 10
            width: parent.width - 24
            spacing: 10
            Icon { name: "check"; tone: step.ready ? Theme.amber : Theme.faint; size: 18 }
            ColumnLayout {
                spacing: 0
                PlainText { text: step.ready ? step.texts.tested : step.texts.last_tested; color: Theme.muted; font.pixelSize: 13 }
                PlainText { objectName: "tested"; text: step.verified ? step.verified.model : ""; font.weight: Font.DemiBold; wrapMode: Text.WrapAnywhere; Layout.fillWidth: true }
                PlainText {
                    visible: !!text
                    text: step.verified ? [step.verified.aws_profile && step.page.fill(step.texts.profile_named, { name: step.verified.aws_profile }), step.verified.aws_region, step.verified.api_base].filter(Boolean).join(" · ") : ""
                    color: Theme.muted
                    font.pixelSize: 13
                    wrapMode: Text.WrapAnywhere
                    Layout.fillWidth: true
                }
            }
            AmberButton { objectName: "useTested"; visible: !step.ready; enabled: step.idle; text: step.texts.use_tested; onClicked: step.useTested() }
        }
    }
    Hint { visible: !!step.verified && !step.ready; text: step.texts.differs }

    ColumnLayout {
        enabled: !step.page.launching
        opacity: enabled ? 1 : 0.6
        spacing: 12
        Layout.fillWidth: true
        Flow {
            spacing: 8
            Layout.fillWidth: true
            Repeater {
                model: step.page.app.startTexts.providers
                AmberButton {
                    required property var modelData
                    objectName: "provider-" + modelData.name
                    chip: true
                    text: modelData.name
                    chosen: step.prefix === modelData.prefix
                    onClicked: step.choose(modelData.prefix)
                }
            }
            AmberButton { objectName: "provider-other"; chip: true; text: step.texts.other_provider; chosen: !step.prefix; onClicked: step.choose("") }
        }
        Labeled {
            label: step.texts.model
            AmberField {
                id: model_
                objectName: "model"
                prefix: step.prefix
                placeholderText: step.prefix ? "" : step.texts.model_example
                Accessible.name: step.prefix ? step.page.fill(step.texts.model_after, { prefix: step.prefix }) : step.texts.model
                Layout.fillWidth: true
                // A whole name that is pasted already brings it along.
                property int before: 0
                onTextEdited: if (step.prefix && length > before + 1 && text.trim().startsWith(step.prefix)) text = text.trim().slice(step.prefix.length)
                onTextChanged: before = length
                onAccepted: step.connect()
            }
        }
        Hint { text: (step.page.app.startTexts.providers.find(provider => provider.prefix === step.prefix) || { hint: step.texts.any_model }).hint }
        GridLayout {
            visible: step.bedrock
            columns: step.width >= 520 ? 2 : 1
            columnSpacing: 12
            rowSpacing: 12
            uniformCellWidths: true
            Layout.fillWidth: true
            Labeled {
                label: step.texts.aws_profile
                AmberField {
                    id: profile_
                    objectName: "awsProfile"
                    rightPadding: 40
                    placeholderText: step.texts.from_shell
                    Accessible.name: step.texts.aws_profile
                    Layout.fillWidth: true
                    onAccepted: step.connect()
                    Keys.onDownPressed: profiles.open()
                    SignButton {
                        visible: step.defaults.aws_profiles.length > 0
                        anchors { right: parent.right; rightMargin: 4; verticalCenter: parent.verticalCenter }
                        sign: "chevron-down"
                        text: step.texts.aws_profile
                        onClicked: profiles.open()
                    }
                    PickList {
                        id: profiles
                        value: profile_.text.trim()
                        entries: step.defaults.aws_profiles.map(profile => ({ value: profile.name, title: profile.name, detail: profile.region }))
                        onChosen: value => { profile_.text = value; profile_.forceActiveFocus(); }
                    }
                }
            }
            Labeled {
                label: step.texts.aws_region
                AmberField {
                    id: region_
                    objectName: "awsRegion"
                    // The field would read markup in a placeholder.
                    readonly property string home: (step.defaults.aws_profiles.find(profile => profile.name === profile_.text) || {}).region || ""
                    placeholderText: /^[a-z0-9-]+$/.test(home) ? home : step.texts.region_example
                    Accessible.name: step.texts.aws_region
                    Layout.fillWidth: true
                    onAccepted: step.connect()
                }
            }
        }
        Labeled {
            visible: !!step.offered
            label: step.offered ? step.page.fill(step.texts.models_in, { region: step.offered.aws_region }) : ""
            Pick {
                objectName: "offered"
                value: step.model
                placeholder: entries.length ? step.page.fill(step.texts.choose_model, { count: entries.length }) : step.texts.no_models
                entries: step.offered ? step.listed(true).concat(step.listed(false)) : []
                Accessible.name: parent.label
                onChosen: value => step.setModel(value)
            }
        }
        Hint { visible: !!step.offered; text: step.texts.models_hint }
        GridLayout {
            visible: !step.chatgpt
            columns: step.width >= 520 ? 2 : 1
            columnSpacing: 12
            rowSpacing: 12
            uniformCellWidths: true
            Layout.fillWidth: true
            Labeled {
                label: step.texts.key
                AmberField {
                    id: key_
                    objectName: "key"
                    echoMode: TextInput.Password
                    passwordMaskDelay: 0
                    inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                    placeholderText: step.setup.has_key ? step.texts.keep_key : step.bedrock ? step.texts.key_not_needed : step.texts.key_private
                    Accessible.name: step.texts.key
                    Accessible.passwordEdit: true
                    Layout.fillWidth: true
                    onTextChanged: step.keyRevision++
                    onTextEdited: step.keyFor = step.provider(step.prefix || step.model)
                    onAccepted: step.connect()
                }
            }
            Labeled {
                label: step.texts.address
                AmberField { id: base_; objectName: "address"; placeholderText: step.texts.address_default; Accessible.name: step.texts.address; Layout.fillWidth: true; onAccepted: step.connect() }
            }
        }
        Hint { text: step.texts.saved + (step.bedrock ? " " + step.texts.aws_not_saved : "") }
    }

    Flow {
        spacing: 8
        Layout.fillWidth: true
        AmberButton { id: test_; objectName: "test"; primary: !step.ready; enabled: !!step.model; text: step.ready ? step.texts.test_again : step.texts.test; onClicked: step.connect() }
        AmberButton { objectName: "signIn"; visible: !!step.service; text: step.chatgpt && step.inChatgpt ? step.texts.sign_in_again : step.page.fill(step.texts.sign_in_to, { service: step.chatgpt ? "ChatGPT" : "AWS" }); onClicked: step.signIn(false) }
        AmberButton { objectName: "useCode"; visible: step.service === "aws"; text: step.texts.use_code; onClicked: step.signIn(true) }
        AmberButton { objectName: "listModels"; visible: step.bedrock && !base_.text.trim(); text: step.texts.list_models; onClicked: step.list() }
        AmberButton {
            objectName: "signOut"
            visible: !!step.leaving
            text: ({ aws: step.texts.sign_out_aws, chatgpt: step.texts.sign_out_chatgpt, key: step.texts.forget })[step.leaving] || ""
            onClicked: {
                if (!step.idle) return;
                question.what = step.leaving;
                question.profile = step.current.aws_profile;
                question.text = { aws: step.texts.ask_sign_out_aws, chatgpt: step.texts.ask_sign_out_chatgpt, key: step.texts.ask_forget }[step.leaving];
                question.yes = text;
                question.open();
            }
        }
        AmberButton {
            objectName: "cancelStep"
            visible: ["connecting", "listing", "signing_in"].includes(step.phase)
            text: step.texts.cancel
            // Before it goes, the focus moves on.
            onVisibleChanged: if (!visible && activeFocus) test_.forceActiveFocus()
            onClicked: step.page.send("setup.cancel", {}, () => {}, reason => step.page.say("connecting", reason))
        }
        Row {
            height: 36
            spacing: 6
            Spinner { visible: !step.idle && !step.page.launching; tone: Theme.amber; anchors.verticalCenter: parent.verticalCenter }
            PlainText {
                objectName: "modelStatus"
                anchors.verticalCenter: parent.verticalCenter
                color: Theme.muted
                font.pixelSize: 13
                text: ({ connecting: step.texts.asking_model, listing: step.texts.asking_aws, signing_in: step.texts.waiting_sign_in, signing_out: step.texts.signing_out })[step.phase]
                    || (step.service && step.setup.signed_in === step.service ? step.texts.signed_in : step.setup.signed_out || (step.ready ? step.texts.model_answers : ""))
            }
        }
    }
    Question {
        id: question
        property string what
        property string profile
        onAgreed: step.signOut(what, profile)
    }
    SignInCode { visible: !!step.setup.sign_in; place: step.setup.sign_in || null; aws: step.service === "aws"; texts: step.texts; mono: step.page.mono }
    GridLayout {
        id: exchange
        readonly property bool running: step.phase === "connecting"
        visible: !!step.test && step.testIsCurrent && (running || step.test.answer !== undefined || step.setup.failed_step === "connecting")
        columns: 2
        columnSpacing: 14
        rowSpacing: 4
        Layout.fillWidth: true
        PlainText { text: step.texts.asked; color: Theme.faint; font.pixelSize: 13 }
        PlainText { text: step.test ? step.test.question + "  " + step.test.model : ""; font.pixelSize: 13; wrapMode: Text.Wrap; Layout.fillWidth: true }
        PlainText { text: step.texts.answer; color: Theme.faint; font.pixelSize: 13 }
        PlainText {
            property int seconds: 0
            objectName: "answer"
            text: exchange.running ? seconds + " s" : !step.test || step.test.answer === undefined ? step.texts.no_answer
                : (step.test.answer || step.texts.no_text) + "  " + step.page.fill(step.texts.after, { seconds: step.test.seconds ?? 0 })
            font.pixelSize: 13
            wrapMode: Text.Wrap
            Layout.fillWidth: true
            Timer { interval: 1000; repeat: true; running: exchange.running; onRunningChanged: if (running) parent.seconds = 0; onTriggered: parent.seconds++ }
        }
    }
    Problem {
        objectName: "modelProblem"
        text: step.page.failure("connecting", step.testIsCurrent) || step.page.failure("listing", true) || step.page.failure("signing_in", true) || step.page.failure("signing_out", true)
    }
}
