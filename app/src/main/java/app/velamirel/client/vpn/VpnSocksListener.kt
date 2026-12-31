package app.velamirel.client.vpn

import app.velamirel.client.core.VelaNative

/**
 * Owned by the VPN under tunnelMutex, separate from standalone DPI and MTProto.
 * A valid configuration may outlive a failed bind, but a port must never outlive its listener.
 */
internal class VpnSocksListener(
    private val readPort: () -> Int = { VelaNative.getMirrlyListenPorts().socks5Port },
    private val start: (Boolean) -> Int = { VelaNative.startMirrlySocks5("127.0.0.1", 0, it) },
    private val close: () -> Unit = { VelaNative.stopMirrlySocks5() },
    private val log: (String) -> Unit = { VelaNative.appendHostLog("tg_port", it) },
) {
    private var configuredVerbose: Boolean? = null
    var port: Int = 0
        private set

    fun configure(result: Int, verbose: Boolean) {
        if (result != 0) {
            log("vpn socks5 configure failed rc=$result")
            stop()
            return
        }
        if (configuredVerbose != null && configuredVerbose != verbose) stop()
        configuredVerbose = verbose
        verify()
    }

    /** Re-read native state even on a warm handover. Never open a loopback test connection. */
    fun verify(): Int {
        val verbose = configuredVerbose ?: return 0
        val actual = readPort()
        if (actual in 1..65535) {
            if (actual != port) log("vpn socks5 listening actual=$actual previous=$port")
            port = actual
            return port
        }
        if (port > 0) log("vpn socks5 listener lost previous=$port")
        port = 0
        val rc = start(verbose)
        if (rc != 0) {
            log("vpn socks5 start failed requested=0 rc=$rc")
            return 0
        }
        val bound = readPort()
        if (bound !in 1..65535) {
            log("vpn socks5 missing port after start")
            close()
            return 0
        }
        log("vpn socks5 listening actual=$bound")
        port = bound
        return port
    }

    fun checkForChanges(reload: (Int) -> Unit) {
        val before = port
        val current = verify()
        if (before != current) reload(current)
    }

    fun stop() {
        if (configuredVerbose == null && readPort() <= 0) return
        configuredVerbose = null
        port = 0
        runCatching { close() }.onFailure { log("vpn socks5 stop failed") }
    }
}
