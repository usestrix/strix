import QtQuick

Icon {
    id: spinner
    name: "loader-circle"
    RotationAnimator on rotation { running: spinner.visible; from: 0; to: 360; duration: 1000; loops: Animation.Infinite }
}
