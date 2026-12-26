import QtQuick
import Quickshell
import Quickshell.Io
import qs.Ui

BarWidget {
    id: root
    moduleName: "io.github.sonataofsin.omacleaner"

    readonly property bool opened: panelLoader.item ? panelLoader.item.opened === true : false
    readonly property bool popoutSwitchClosing: panelLoader.item ? panelLoader.item.popoutSwitchClosing === true : false

    property string barLabel: "Clean"
    property string tooltipSummary: "OmaCleaner — Click to inspect storage, clean caches & run 8-layer Security Shield"
    property string pluginDir: {
        var resolved = Qt.resolvedUrl(".").toString()
        if (resolved.indexOf("file://") === 0)
            resolved = resolved.slice(7)
        if (resolved.length > 1 && resolved.endsWith("/"))
            resolved = resolved.slice(0, -1)
        return resolved
    }

    function open() {
        if (panelLoader.item)
            panelLoader.item.open()
    }

    function close() {
        if (panelLoader.item)
            panelLoader.item.close()
    }

    function toggle() {
        if (panelLoader.item)
            panelLoader.item.toggle()
    }

    function closeForPopoutSwitch() {
        if (panelLoader.item)
            panelLoader.item.closeForPopoutSwitch()
    }

    function injectPanel() {
        if (!panelLoader.item)
            return
        panelLoader.item.bar = root.bar
        panelLoader.item.anchorItem = button
        panelLoader.item.hostWidget = root
        panelLoader.item.pluginDir = root.pluginDir
    }

    function formatShortBytes(bytes) {
        if (!bytes || bytes <= 0)
            return "Clean"
        var gb = 1024 * 1024 * 1024
        var mb = 1024 * 1024
        if (bytes >= gb)
            return (bytes / gb).toFixed(1) + " GB"
        if (bytes >= mb)
            return Math.round(bytes / mb) + " MB"
        return Math.max(1, Math.round(bytes / 1024)) + " KB"
    }

    function applySummary(parsed) {
        if (!parsed)
            return
        var scan = parsed.scan || parsed
        var total = scan.total_reclaimable_bytes || 0
        var quick = scan.quick_clean_bytes || 0
        var avRep = parsed.av && parsed.av.report ? parsed.av.report : null
        var threats = avRep && avRep.findings ? avRep.findings.length : 0
        var score = avRep && avRep.security_score !== undefined ? avRep.security_score : 100

        if (threats > 0) {
            root.barLabel = "⚠ " + threats + " | " + root.formatShortBytes(total)
            root.tooltipSummary = "OmaCleaner Shield (" + score + "/100) — " + threats + " security finding(s), " + root.formatShortBytes(total) + " recoverable"
        } else {
            root.barLabel = root.formatShortBytes(total)
            root.tooltipSummary = total > 0
                ? "OmaCleaner — " + root.formatShortBytes(total) + " recoverable (" + root.formatShortBytes(quick) + " Quick Clean) • Shield: " + score + "/100"
                : "OmaCleaner — System clean • 8-Layer Shield: " + score + "/100"
        }
    }

    function refreshSummary() {
        if (summaryProc.running)
            return
        summaryProc.stdoutBuf = ""
        summaryProc.running = true
    }

    implicitWidth: button.implicitWidth
    implicitHeight: button.implicitHeight
    onBarChanged: injectPanel()

    Process {
        id: summaryProc
        property string stdoutBuf: ""
        command: [
            "sh", "-c",
            "BIN=$(command -v omacleaner-cli || true); " +
            "if [ -z \"$BIN\" ] && [ -x \"$HOME/.local/bin/omacleaner-cli\" ]; then BIN=\"$HOME/.local/bin/omacleaner-cli\"; fi; " +
            "if [ -z \"$BIN\" ] && [ -x \"${XDG_CACHE_HOME:-$HOME/.cache}/omacleaner-build/release/omacleaner-cli\" ]; then BIN=\"${XDG_CACHE_HOME:-$HOME/.cache}/omacleaner-build/release/omacleaner-cli\"; fi; " +
            "if [ -z \"$BIN\" ] && [ -x \"$1/target/release/omacleaner-cli\" ]; then BIN=\"$1/target/release/omacleaner-cli\"; fi; " +
            "if [ -n \"$BIN\" ]; then " +
            "  exec \"$BIN\" summary --json 2>/dev/null; " +
            "else " +
            "  C=$(du -sb \"$HOME/.cache\" 2>/dev/null | awk '{print $1}'); " +
            "  printf '{\"scan\":{\"total_reclaimable_bytes\":%s,\"quick_clean_bytes\":%s},\"av\":null,\"fallback\":true}\\n' \"${C:-0}\" \"${C:-0}\"; " +
            "fi",
            "sh", root.pluginDir
        ]
        stdout: SplitParser {
            splitMarker: ""
            onRead: function(data) {
                summaryProc.stdoutBuf += data
            }
        }
        onExited: function(exitCode) {
            if (exitCode !== 0 || !summaryProc.stdoutBuf)
                return
            try {
                root.applySummary(JSON.parse(summaryProc.stdoutBuf))
            } catch (e) {
                root.barLabel = "Clean"
            }
        }
    }

    Timer {
        interval: (typeof settings !== "undefined" && settings && Number(settings.refreshIntervalSec) >= 60)
            ? Math.min(3600, Number(settings.refreshIntervalSec)) * 1000
            : 300000
        running: true
        repeat: true
        triggeredOnStart: true
        onTriggered: root.refreshSummary()
    }

    Loader {
        id: panelLoader
        active: true
        source: Qt.resolvedUrl("Panel.qml")
        visible: false
        onLoaded: {
            root.injectPanel()
            Qt.callLater(root.injectPanel)
        }
    }

    WidgetButton {
        id: button
        anchors.fill: parent
        bar: root.bar
        text: "󰃢 " + root.barLabel
        tooltipText: root.tooltipSummary
        onPressed: function(buttonCode) {
            if (buttonCode === Qt.LeftButton)
                root.toggle()
        }
    }
}
