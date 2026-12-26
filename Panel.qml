import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Ui

Panel {
    id: root
    moduleName: "io.github.sonataofsin.omacleaner"
    manageIpc: false

    property var anchorItem: null
    property var hostWidget: null
    property string pluginDir: ""

    property bool busy: false
    property bool cliInstalled: false
    property bool guiInstalled: false
    property string statusText: "Ready to scan"
    property string diskSummary: "Checking disk capacity..."
    property real diskUsedPercent: 0
    property string securitySummary: "Security Shield: Checking..."
    property int securityScore: 100
    property int threatCount: 0
    property int fixablePermsCount: 0
    property int quarantineCount: 0
    property real totalReclaimable: 0
    property real quickCleanBytes: 0
    property var categories: []

    function open() {
        root.controller.show()
        root.runScan()
    }

    function close() {
        root.controller.hide()
    }

    function switchPanel(direction) {
        if (root.bar && typeof root.bar.switchPanelFrom === "function")
            return root.bar.switchPanelFrom(root.hostWidget || root, direction)
        return false
    }

    function formatBytes(bytes) {
        if (!bytes || bytes <= 0)
            return "0 B"
        var gb = 1024 * 1024 * 1024
        var mb = 1024 * 1024
        var kb = 1024
        if (bytes >= gb)
            return (bytes / gb).toFixed(2) + " GB"
        if (bytes >= mb)
            return (bytes / mb).toFixed(1) + " MB"
        if (bytes >= kb)
            return (bytes / kb).toFixed(1) + " KB"
        return Math.round(bytes) + " B"
    }

    function anyProcRunning() {
        return scanProc.running || cleanProc.running || avProc.running || fixPermsProc.running
    }

    function runScan() {
        if (root.anyProcRunning())
            return
        root.busy = true
        root.statusText = "Scanning 13 cache categories, storage & 8-layer security..."
        scanProc.stdoutBuf = ""
        scanProc.running = true
    }

    function runQuickClean() {
        if (root.anyProcRunning() || !root.cliInstalled)
            return
        root.busy = true
        root.statusText = "Running safe Quick Clean..."
        cleanProc.stdoutBuf = ""
        cleanProc.running = true
    }

    function runAvScan() {
        if (root.anyProcRunning() || !root.cliInstalled)
            return
        root.busy = true
        root.statusText = "Running 8-layer Antivirus & EDR Security Shield..."
        avProc.stdoutBuf = ""
        avProc.running = true
    }

    function runFixPermissions() {
        if (root.anyProcRunning() || !root.cliInstalled)
            return
        root.busy = true
        root.statusText = "Repairing SSH, GPG & hook permissions..."
        fixPermsProc.stdoutBuf = ""
        fixPermsProc.running = true
    }

    function launchFullApp() {
        root.close()
        Quickshell.execDetached([
            "sh", "-c",
            "BIN=$(command -v omacleaner || true); " +
            "if [ -z \"$BIN\" ] && [ -x \"$HOME/.local/bin/omacleaner\" ]; then BIN=\"$HOME/.local/bin/omacleaner\"; fi; " +
            "if [ -z \"$BIN\" ] && [ -x \"${XDG_CACHE_HOME:-$HOME/.cache}/omacleaner-build/release/omacleaner\" ]; then BIN=\"${XDG_CACHE_HOME:-$HOME/.cache}/omacleaner-build/release/omacleaner\"; fi; " +
            "if [ -z \"$BIN\" ] && [ -x \"$1/target/release/omacleaner\" ]; then BIN=\"$1/target/release/omacleaner\"; fi; " +
            "if [ -n \"$BIN\" ]; then exec \"$BIN\"; fi",
            "sh", root.pluginDir
        ])
    }

    function buildNativeApp() {
        root.close()
        Quickshell.execDetached([
            "sh", "-c",
            "INNER='bash \"$1/install.sh\" && (\"$HOME/.local/bin/omacleaner\" >/dev/null 2>&1 &); echo \"\"; echo \"Done! Press Enter to close.\"; read'; " +
            "if command -v xdg-terminal-exec >/dev/null 2>&1; then exec xdg-terminal-exec sh -c \"$INNER\" sh \"$1\"; " +
            "elif command -v foot >/dev/null 2>&1; then exec foot sh -c \"$INNER\" sh \"$1\"; " +
            "elif command -v alacritty >/dev/null 2>&1; then exec alacritty -e sh -c \"$INNER\" sh \"$1\"; " +
            "elif command -v ghostty >/dev/null 2>&1; then exec ghostty -e sh -c \"$INNER\" sh \"$1\"; " +
            "else exec sh -c \"$INNER\" sh \"$1\"; fi",
            "sh", root.pluginDir
        ])
    }

    Process {
        id: scanProc
        property string stdoutBuf: ""
        command: [
            "sh", "-c",
            "CLI=$(command -v omacleaner-cli || true); " +
            "if [ -z \"$CLI\" ] && [ -x \"$HOME/.local/bin/omacleaner-cli\" ]; then CLI=\"$HOME/.local/bin/omacleaner-cli\"; fi; " +
            "if [ -z \"$CLI\" ] && [ -x \"${XDG_CACHE_HOME:-$HOME/.cache}/omacleaner-build/release/omacleaner-cli\" ]; then CLI=\"${XDG_CACHE_HOME:-$HOME/.cache}/omacleaner-build/release/omacleaner-cli\"; fi; " +
            "if [ -z \"$CLI\" ] && [ -x \"$1/target/release/omacleaner-cli\" ]; then CLI=\"$1/target/release/omacleaner-cli\"; fi; " +
            "if [ -n \"$CLI\" ]; then " +
            "  exec \"$CLI\" summary --json 2>/dev/null; " +
            "else " +
            "  DISK=$(df -h \"$HOME\" 2>/dev/null | awk 'NR==2 {print $3 \" used of \" $2 \" (\" $4 \" free)\"}' | tr -d '\"\\\\'); " +
            "  C_USER=$(du -sb \"$HOME/.cache\" 2>/dev/null | awk '{print $1}'); " +
            "  C_THUMB=$(du -sb \"$HOME/.cache/thumbnails\" 2>/dev/null | awk '{print $1}'); " +
            "  C_PAC=$(du -sb /var/cache/pacman/pkg 2>/dev/null | awk '{print $1}'); " +
            "  C_TRASH=$(du -sb \"$HOME/.local/share/Trash\" 2>/dev/null | awk '{print $1}'); " +
            "  printf '{\"cli\":false,\"gui\":false,\"disk\":\"%s\",\"fallback\":{\"cache\":%s,\"thumbnails\":%s,\"pacman\":%s,\"trash\":%s}}\\n' " +
            "    \"$DISK\" \"${C_USER:-0}\" \"${C_THUMB:-0}\" \"${C_PAC:-0}\" \"${C_TRASH:-0}\"; " +
            "fi",
            "sh", root.pluginDir
        ]
        stdout: SplitParser {
            splitMarker: ""
            onRead: function(data) {
                scanProc.stdoutBuf += data
            }
        }
        onExited: function(exitCode) {
            root.busy = false
            if (exitCode !== 0 || !scanProc.stdoutBuf) {
                root.statusText = "Scan failed — check omacleaner-cli"
                return
            }
            try {
                var data = JSON.parse(scanProc.stdoutBuf)
                root.cliInstalled = data.cli === true
                root.guiInstalled = data.gui === true
                root.diskSummary = data.disk || "Storage info unavailable"
                root.diskUsedPercent = data.disk_used_percent || 0
                root.fixablePermsCount = data.fixable_permissions_count || 0
                root.quarantineCount = data.quarantine_count || 0

                if (data.cli && data.scan) {
                    root.totalReclaimable = data.scan.total_reclaimable_bytes || 0
                    root.quickCleanBytes = data.scan.quick_clean_bytes || 0
                    var list = []
                    var cats = data.scan.categories || []
                    for (var i = 0; i < cats.length; i++) {
                        if (cats[i].available && cats[i].reclaimable_bytes > 0) {
                            list.push({
                                title: root.prettyCategory(cats[i].category),
                                bytes: cats[i].reclaimable_bytes,
                                note: cats[i].status_note || ""
                            })
                        }
                    }
                    list.sort(function(a, b) { return b.bytes - a.bytes })
                    root.categories = list.slice(0, 7)
                    root.statusText = root.totalReclaimable > 0
                        ? "Quick Clean: " + root.formatBytes(root.quickCleanBytes) + " safe now"
                        : "System caches are clean"

                    if (data.av && data.av.report) {
                        var avRep = data.av.report
                        var layers = avRep.active_engines ? avRep.active_engines.length : 8
                        root.securityScore = avRep.security_score !== undefined ? avRep.security_score : 100
                        root.threatCount = avRep.findings ? avRep.findings.length : 0
                        root.securitySummary = root.threatCount > 0
                            ? "⚠ Shield " + root.securityScore + "/100 • " + root.threatCount + " finding(s) (" + layers + " layers)"
                            : "Shield " + root.securityScore + "/100 • " + layers + " layers active (" + (avRep.files_scanned || 0) + " files)"
                    }

                    // Push fresh telemetry directly into host BarWidget with zero duplicate scan!
                    if (root.hostWidget && typeof root.hostWidget.applySummary === "function")
                        root.hostWidget.applySummary(data)
                } else if (data.fallback) {
                    var fb = data.fallback
                    var total = (fb.cache || 0) + (fb.pacman || 0) + (fb.trash || 0)
                    root.totalReclaimable = total
                    root.quickCleanBytes = fb.cache || 0
                    root.categories = [
                        { title: "User & App Caches", bytes: fb.cache || 0, note: "~/.cache" },
                        { title: "Pacman Package Cache", bytes: fb.pacman || 0, note: "/var/cache/pacman/pkg" },
                        { title: "Thumbnails", bytes: fb.thumbnails || 0, note: "~/.cache/thumbnails" },
                        { title: "Trash Bin", bytes: fb.trash || 0, note: "~/.local/share/Trash" }
                    ].filter(function(x) { return x.bytes > 0 })
                    root.securitySummary = "Build native binaries to enable 8-Layer Antivirus Shield"
                    root.statusText = "Build Rust binaries once to enable Quick Clean, Antivirus & GUI"
                }
            } catch (e) {
                root.statusText = "Unable to parse scan telemetry"
            }
        }
    }

    Process {
        id: cleanProc
        property string stdoutBuf: ""
        command: [
            "sh", "-c",
            "CLI=$(command -v omacleaner-cli || true); " +
            "if [ -z \"$CLI\" ] && [ -x \"$HOME/.local/bin/omacleaner-cli\" ]; then CLI=\"$HOME/.local/bin/omacleaner-cli\"; fi; " +
            "if [ -z \"$CLI\" ] && [ -x \"${XDG_CACHE_HOME:-$HOME/.cache}/omacleaner-build/release/omacleaner-cli\" ]; then CLI=\"${XDG_CACHE_HOME:-$HOME/.cache}/omacleaner-build/release/omacleaner-cli\"; fi; " +
            "if [ -z \"$CLI\" ] && [ -x \"$1/target/release/omacleaner-cli\" ]; then CLI=\"$1/target/release/omacleaner-cli\"; fi; " +
            "exec \"$CLI\" clean --quick --json 2>/dev/null",
            "sh", root.pluginDir
        ]
        stdout: SplitParser {
            splitMarker: ""
            onRead: function(data) {
                cleanProc.stdoutBuf += data
            }
        }
        onExited: function(exitCode) {
            root.busy = false
            if (exitCode === 0 && cleanProc.stdoutBuf) {
                try {
                    var rep = JSON.parse(cleanProc.stdoutBuf)
                    root.statusText = "Recovered " + root.formatBytes(rep.total_bytes_freed || 0) + " (" + (rep.total_items_cleaned || 0) + " items)"
                } catch (e) {
                    root.statusText = "Quick Clean complete"
                }
            } else {
                root.statusText = "Quick Clean encountered an error"
            }
            root.runScan()
        }
    }

    Process {
        id: avProc
        property string stdoutBuf: ""
        command: [
            "sh", "-c",
            "CLI=$(command -v omacleaner-cli || true); " +
            "if [ -z \"$CLI\" ] && [ -x \"$HOME/.local/bin/omacleaner-cli\" ]; then CLI=\"$HOME/.local/bin/omacleaner-cli\"; fi; " +
            "if [ -z \"$CLI\" ] && [ -x \"${XDG_CACHE_HOME:-$HOME/.cache}/omacleaner-build/release/omacleaner-cli\" ]; then CLI=\"${XDG_CACHE_HOME:-$HOME/.cache}/omacleaner-build/release/omacleaner-cli\"; fi; " +
            "if [ -z \"$CLI\" ] && [ -x \"$1/target/release/omacleaner-cli\" ]; then CLI=\"$1/target/release/omacleaner-cli\"; fi; " +
            "exec \"$CLI\" av --quick --json 2>/dev/null",
            "sh", root.pluginDir
        ]
        stdout: SplitParser {
            splitMarker: ""
            onRead: function(data) {
                avProc.stdoutBuf += data
            }
        }
        onExited: function(exitCode) {
            root.busy = false
            if (exitCode === 0 && avProc.stdoutBuf) {
                try {
                    var parsed = JSON.parse(avProc.stdoutBuf)
                    var rep = parsed.report || parsed
                    var layers = rep.active_engines ? rep.active_engines.length : 8
                    root.securityScore = rep.security_score !== undefined ? rep.security_score : 100
                    root.threatCount = rep.findings ? rep.findings.length : 0
                    root.securitySummary = root.threatCount > 0
                        ? "⚠ Shield " + root.securityScore + "/100 • " + root.threatCount + " finding(s) (" + layers + " layers)"
                        : "Shield " + root.securityScore + "/100 • " + layers + " layers active (" + (rep.files_scanned || 0) + " files)"
                    root.statusText = rep.status_headline || "Security scan finished"
                } catch (e) {
                    root.statusText = "Antivirus scan complete"
                }
            } else {
                root.statusText = "Antivirus scan encountered an error"
            }
            if (root.hostWidget && typeof root.hostWidget.refreshSummary === "function")
                root.hostWidget.refreshSummary()
        }
    }

    Process {
        id: fixPermsProc
        property string stdoutBuf: ""
        command: [
            "sh", "-c",
            "CLI=$(command -v omacleaner-cli || true); " +
            "if [ -z \"$CLI\" ] && [ -x \"$HOME/.local/bin/omacleaner-cli\" ]; then CLI=\"$HOME/.local/bin/omacleaner-cli\"; fi; " +
            "if [ -z \"$CLI\" ] && [ -x \"${XDG_CACHE_HOME:-$HOME/.cache}/omacleaner-build/release/omacleaner-cli\" ]; then CLI=\"${XDG_CACHE_HOME:-$HOME/.cache}/omacleaner-build/release/omacleaner-cli\"; fi; " +
            "if [ -z \"$CLI\" ] && [ -x \"$1/target/release/omacleaner-cli\" ]; then CLI=\"$1/target/release/omacleaner-cli\"; fi; " +
            "exec \"$CLI\" av --quick --fix-permissions --json 2>/dev/null",
            "sh", root.pluginDir
        ]
        stdout: SplitParser {
            splitMarker: ""
            onRead: function(data) {
                fixPermsProc.stdoutBuf += data
            }
        }
        onExited: function(exitCode) {
            root.busy = false
            root.statusText = exitCode === 0 ? "Repaired SSH/GPG/hook permissions" : "Permission repair failed"
            root.runScan()
        }
    }

    function prettyCategory(id) {
        var map = {
            pacman_cache: "Pacman Cache",
            aur_cache: "AUR Build Cache",
            orphaned_packages: "Orphaned Packages",
            user_app_cache: "App Caches",
            developer_caches: "Dev Toolchain Caches",
            browser_cache: "Browser Caches",
            thumbnails: "Thumbnails",
            temp_files: "Temp Files",
            systemd_journal: "Systemd Journal",
            systemd_coredumps: "Crash Coredumps",
            flatpak_unused: "Flatpak Unused",
            container_cache: "Container Cache",
            trash: "Trash Bin"
        }
        return map[id] || id
    }

    KeyboardPanel {
        id: panel
        anchorItem: root.anchorItem
        owner: root.hostWidget || root
        bar: root.bar
        open: root.opened
        focusTarget: keyCatcher
        contentWidth: panel.fittedContentWidth(Style.space(396))
        contentHeight: panel.fittedContentHeight(content.implicitHeight)

        PanelKeyCatcher {
            id: keyCatcher
            anchors.fill: parent
            onCloseRequested: root.close()
            onTabRequested: function(direction) {
                root.switchPanel(direction)
            }

            Column {
                id: content
                width: parent.width
                spacing: Style.space(10)

                Row {
                    width: parent.width
                    spacing: Style.space(8)

                    Column {
                        width: parent.width - recoverLabel.implicitWidth - Style.space(8)
                        spacing: Style.space(2)

                        Text {
                            width: parent.width
                            text: "OmaCleaner"
                            color: root.barForeground
                            font.family: root.bar ? root.bar.fontFamily : Style.font.family
                            font.pixelSize: Style.font.subtitle
                            font.bold: true
                        }

                        Text {
                            width: parent.width
                            text: root.diskSummary
                            color: root.barForeground
                            opacity: 0.72
                            font.family: root.bar ? root.bar.fontFamily : Style.font.family
                            font.pixelSize: Style.font.caption
                            elide: Text.ElideRight
                        }
                    }

                    Text {
                        id: recoverLabel
                        anchors.verticalCenter: parent.verticalCenter
                        text: root.formatBytes(root.totalReclaimable)
                        color: root.barForeground
                        font.family: root.bar ? root.bar.fontFamily : Style.font.family
                        font.pixelSize: Style.font.title
                        font.bold: true
                    }
                }

                Rectangle {
                    width: parent.width
                    height: Style.space(5)
                    radius: Style.space(3)
                    color: Qt.rgba(1, 1, 1, 0.10)
                    visible: root.diskUsedPercent > 0

                    Rectangle {
                        width: Math.max(Style.space(6), parent.width * Math.min(1.0, root.diskUsedPercent / 100.0))
                        height: parent.height
                        radius: parent.radius
                        color: root.diskUsedPercent >= 88 ? "#f7768e" : (root.diskUsedPercent >= 75 ? "#e0af68" : "#7aa2f7")
                    }
                }

                Row {
                    width: parent.width
                    spacing: Style.space(6)

                    Text {
                        width: root.fixablePermsCount > 0 ? parent.width - fixPermBtn.width - Style.space(6) : parent.width
                        anchors.verticalCenter: parent.verticalCenter
                        text: root.securitySummary
                        color: root.threatCount > 0 ? "#f7768e" : "#9ece6a"
                        font.family: root.bar ? root.bar.fontFamily : Style.font.family
                        font.pixelSize: Style.font.caption
                        font.bold: true
                        wrapMode: Text.WordWrap
                    }

                    Rectangle {
                        id: fixPermBtn
                        visible: root.fixablePermsCount > 0 && root.cliInstalled
                        width: Style.space(76)
                        height: Style.space(22)
                        radius: Style.space(5)
                        color: fixPermMouse.containsMouse ? Qt.rgba(0.88, 0.69, 0.41, 0.42) : Qt.rgba(0.88, 0.69, 0.41, 0.25)

                        Text {
                            anchors.centerIn: parent
                            text: "Fix Perms"
                            color: root.barForeground
                            font.family: root.bar ? root.bar.fontFamily : Style.font.family
                            font.pixelSize: Style.font.caption
                            font.bold: true
                        }

                        MouseArea {
                            id: fixPermMouse
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: root.runFixPermissions()
                        }
                    }
                }

                Text {
                    width: parent.width
                    text: root.statusText
                    color: root.barForeground
                    opacity: 0.85
                    font.family: root.bar ? root.bar.fontFamily : Style.font.family
                    font.pixelSize: Style.font.caption
                    wrapMode: Text.WordWrap
                }

                Repeater {
                    model: root.categories
                    delegate: Row {
                        required property var modelData
                        width: content.width
                        spacing: Style.space(8)

                        Text {
                            width: parent.width - sizeText.implicitWidth - Style.space(8)
                            text: modelData.title
                            color: root.barForeground
                            opacity: 0.9
                            font.family: root.bar ? root.bar.fontFamily : Style.font.family
                            font.pixelSize: Style.font.body
                            elide: Text.ElideRight
                        }

                        Text {
                            id: sizeText
                            text: root.formatBytes(modelData.bytes)
                            color: root.barForeground
                            opacity: 0.78
                            font.family: root.bar ? root.bar.fontFamily : Style.font.family
                            font.pixelSize: Style.font.body
                            font.bold: true
                        }
                    }
                }

                Row {
                    width: parent.width
                    spacing: Style.space(6)

                    Rectangle {
                        width: root.cliInstalled ? (parent.width - Style.space(18)) / 4 : (parent.width - Style.space(6)) / 3
                        height: Style.space(30)
                        radius: Style.space(6)
                        color: scanMouse.containsMouse ? Qt.rgba(1, 1, 1, 0.16) : Qt.rgba(1, 1, 1, 0.08)

                        Text {
                            anchors.centerIn: parent
                            text: root.busy ? "..." : "Scan"
                            color: root.barForeground
                            font.family: root.bar ? root.bar.fontFamily : Style.font.family
                            font.pixelSize: Style.font.caption
                            font.bold: true
                        }

                        MouseArea {
                            id: scanMouse
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: root.runScan()
                        }
                    }

                    Rectangle {
                        width: (parent.width - Style.space(18)) / 4
                        height: Style.space(30)
                        radius: Style.space(6)
                        visible: root.cliInstalled
                        color: quickMouse.containsMouse ? Qt.rgba(0.48, 0.64, 0.97, 0.45) : Qt.rgba(0.48, 0.64, 0.97, 0.28)

                        Text {
                            anchors.centerIn: parent
                            text: "Clean"
                            color: root.barForeground
                            font.family: root.bar ? root.bar.fontFamily : Style.font.family
                            font.pixelSize: Style.font.caption
                            font.bold: true
                        }

                        MouseArea {
                            id: quickMouse
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: root.runQuickClean()
                        }
                    }

                    Rectangle {
                        width: (parent.width - Style.space(18)) / 4
                        height: Style.space(30)
                        radius: Style.space(6)
                        visible: root.cliInstalled
                        color: avMouse.containsMouse ? Qt.rgba(0.62, 0.81, 0.42, 0.42) : Qt.rgba(0.62, 0.81, 0.42, 0.24)

                        Text {
                            anchors.centerIn: parent
                            text: "AV Scan"
                            color: root.barForeground
                            font.family: root.bar ? root.bar.fontFamily : Style.font.family
                            font.pixelSize: Style.font.caption
                            font.bold: true
                        }

                        MouseArea {
                            id: avMouse
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: root.runAvScan()
                        }
                    }

                    Rectangle {
                        width: root.cliInstalled ? (parent.width - Style.space(18)) / 4 : (parent.width - Style.space(6)) * 2 / 3
                        height: Style.space(30)
                        radius: Style.space(6)
                        color: appMouse.containsMouse ? Qt.rgba(1, 1, 1, 0.18) : Qt.rgba(1, 1, 1, 0.10)

                        Text {
                            anchors.centerIn: parent
                            text: root.guiInstalled ? "Open App" : "Build App"
                            color: root.barForeground
                            font.family: root.bar ? root.bar.fontFamily : Style.font.family
                            font.pixelSize: Style.font.caption
                            font.bold: true
                        }

                        MouseArea {
                            id: appMouse
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: {
                                if (root.guiInstalled)
                                    root.launchFullApp()
                                else
                                    root.buildNativeApp()
                            }
                        }
                    }
                }
            }
        }
    }
}
