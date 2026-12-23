import QtQuick

// The drawing of Owl.tsx: its view box "-2 0 58 30" at 76 x 39.
Item {
    id: owl
    property string mood: "watching"
    property point pointer
    property real lookX: 0
    property real lookY: 0
    property real blink: 0
    property real leftWink: 0
    property real rightWink: 0
    property real doze: 0
    property real wide: mood === "alert" ? 1 : 0
    property real glow: 0
    readonly property bool awake: mood !== "asleep"
    // Everything the drawing depends on.
    readonly property var pose: [lookX, lookY, blink, leftWink, rightWink, doze, wide, glow]

    implicitWidth: 76
    implicitHeight: 39
    Accessible.ignored: true
    onPoseChanged: canvas.requestPaint()
    onPointerChanged: {
        if (!awake) return;
        const spot = mapFromItem(null, pointer.x, pointer.y), x = spot.x - width / 2, y = spot.y - height / 2;
        const reach = Math.min(1, Math.hypot(x, y) / 200) * 3.2, angle = Math.atan2(y, x);
        lookX = Math.cos(angle) * reach;
        lookY = Math.sin(angle) * reach;
    }
    onAwakeChanged: {
        nod.stop();
        if (awake) {
            doze = 0;
        } else {
            lookX = 0;
            lookY = 4;
            nod.start();
        }
    }
    Behavior on lookX { NumberAnimation { duration: 120; easing.type: Easing.OutQuad } }
    Behavior on lookY { NumberAnimation { duration: 120; easing.type: Easing.OutQuad } }
    Behavior on wide { NumberAnimation { duration: 250; easing.type: Easing.OutQuad } }

    // Fights sleep twice, then gives in.
    SequentialAnimation {
        id: nod
        NumberAnimation { target: owl; property: "doze"; to: 0.53; duration: 620; easing.type: Easing.InOutQuad }
        NumberAnimation { target: owl; property: "doze"; to: 0.29; duration: 310; easing.type: Easing.InOutQuad }
        NumberAnimation { target: owl; property: "doze"; to: 0.76; duration: 570; easing.type: Easing.InOutQuad }
        NumberAnimation { target: owl; property: "doze"; to: 0.59; duration: 260; easing.type: Easing.InOutQuad }
        NumberAnimation { target: owl; property: "doze"; to: 1; duration: 840; easing.type: Easing.InOutQuad }
    }
    // Lids fall faster than they rise.
    SequentialAnimation {
        running: owl.mood === "watching"
        loops: Animation.Infinite
        onStopped: owl.blink = 0
        PauseAnimation { duration: 5700 }
        NumberAnimation { target: owl; property: "blink"; to: 1; duration: 90; easing.type: Easing.InQuad }
        PauseAnimation { duration: 30 }
        NumberAnimation { target: owl; property: "blink"; to: 0; duration: 180; easing.type: Easing.OutQuad }
    }
    SequentialAnimation {
        running: owl.mood === "alert"
        loops: Animation.Infinite
        onStopped: owl.glow = 0
        NumberAnimation { target: owl; property: "glow"; from: 0; to: 1; duration: 800; easing.type: Easing.InOutQuad }
        NumberAnimation { target: owl; property: "glow"; to: 0; duration: 800; easing.type: Easing.InOutQuad }
    }
    component Wink: SequentialAnimation {
        id: wink
        property string eye
        NumberAnimation { target: owl; property: wink.eye; to: 1; duration: 130 }
        PauseAnimation { duration: 60 }
        NumberAnimation { target: owl; property: wink.eye; to: 0; duration: 190 }
    }
    Wink { id: left; eye: "leftWink" }
    Wink { id: right; eye: "rightWink" }
    MouseArea {
        anchors.fill: parent
        cursorShape: Qt.PointingHandCursor
        onClicked: event => { if (owl.awake) (event.x < width / 2 ? left : right).restart(); }
    }

    Canvas {
        id: canvas
        // Room for the glow.
        readonly property int margin: 16
        x: -margin
        y: -margin
        width: 76 + 2 * margin
        height: 39 + 2 * margin
        onPaint: {
            const g = getContext("2d");
            g.reset();
            g.translate(margin, margin);
            g.scale(76 / 58, 76 / 58);
            g.translate(2, 0);
            eye(g, 13, Math.max(owl.blink, owl.leftWink, owl.doze));
            eye(g, 41, Math.max(owl.blink, owl.rightWink, owl.doze));
            g.fillStyle = Theme.text;
            g.beginPath();
            g.moveTo(27, 16);
            g.lineTo(30, 21);
            g.lineTo(27, 27);
            g.lineTo(24, 21);
            g.fill();
        }
        function disc(g, x, y, r, colour) {
            g.fillStyle = colour;
            g.beginPath();
            g.arc(x, y, r, 0, 2 * Math.PI);
            g.fill();
        }
        function lid(g, x, end) {
            g.beginPath();
            g.moveTo(x - 13, 16);
            g.quadraticCurveTo(x, 23, x + 13, 16);
            g.lineTo(x + 13, end);
            g.lineTo(x - 13, end);
            g.fill();
        }
        // Drawn closed and moved out of the eye. Both lids meet on the same curve.
        function eye(g, x, shut) {
            const size = 1 + 0.1 * owl.wide;
            g.save();
            g.translate(x, 14);
            g.scale(size, size);
            g.translate(-x, -14);
            if (owl.wide > 0) {
                g.save();
                g.shadowColor = Qt.rgba(0.957, 0.663, 0.11, owl.wide * (0.65 + 0.3 * owl.glow));
                g.shadowBlur = 7 + 7 * owl.glow;
                disc(g, x, 14, 12, Theme.amber);
                g.restore();
            }
            disc(g, x, 14, 12, Theme.amber);
            disc(g, x + owl.lookX, 14 + owl.lookY, 7, Theme.bg);
            disc(g, x - 2.5 + owl.lookX, 11 + owl.lookY, 1.8, Theme.amber);
            g.save();
            g.beginPath();
            g.arc(x, 14, 12, 0, 2 * Math.PI);
            g.clip();
            g.lineCap = "round";
            g.save();
            g.translate(0, 8 * (1 - shut));
            g.fillStyle = "#6b4a18";
            lid(g, x, 28);
            g.restore();
            g.translate(0, -(17 + 6 * owl.wide) * (1 - shut));
            const shade = g.createLinearGradient(0, -12, 0, 19.5);
            shade.addColorStop(0.4, "#4a3414");
            shade.addColorStop(1, "#b9821f");
            g.fillStyle = shade;
            lid(g, x, -12);
            g.strokeStyle = "#5c4117";
            g.lineWidth = 0.7;
            g.beginPath();
            g.moveTo(x - 10, 6);
            g.quadraticCurveTo(x, 11, x + 10, 6);
            g.moveTo(x - 11, 11);
            g.quadraticCurveTo(x, 17, x + 11, 11);
            g.stroke();
            g.globalAlpha = 0.55;
            g.strokeStyle = "#dba53f";
            g.lineWidth = 0.6;
            g.beginPath();
            for (const dx of [-7, -3.5, 0, 3.5, 7]) {
                const top = 8 - Math.abs(dx) / 4;
                g.moveTo(x + dx, top);
                g.lineTo(x + dx, top + 2.4);
                g.moveTo(x + dx, top + 5);
                g.lineTo(x + dx, top + 7.4);
            }
            g.stroke();
            g.globalAlpha = 1;
            g.strokeStyle = Theme.bg;
            g.lineWidth = 1.8;
            g.beginPath();
            g.moveTo(x - 13, 16);
            g.quadraticCurveTo(x, 23, x + 13, 16);
            g.stroke();
            g.restore();
            g.strokeStyle = "#5c4117";
            g.lineWidth = 0.8;
            g.beginPath();
            g.arc(x, 14, 11.6, 0, 2 * Math.PI);
            g.stroke();
            g.restore();
        }
    }
}
