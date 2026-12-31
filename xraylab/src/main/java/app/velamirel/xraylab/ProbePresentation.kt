package app.velamirel.xraylab

internal val ProbeResult.confirmed get() = stage == ProbeStage.SUCCESS && httpStatus == 204

internal val ProbeStage.messageRes: Int
    get() = when (this) {
        ProbeStage.SUCCESS -> R.string.xr_probe_success
        ProbeStage.NO_NETWORK -> R.string.xr_probe_no_network
        ProbeStage.BUSY -> R.string.xr_probe_busy
        ProbeStage.DNS -> R.string.xr_probe_dns
        ProbeStage.ADDRESS -> R.string.xr_probe_address
        ProbeStage.CONFIG -> R.string.xr_probe_config
        ProbeStage.BIND -> R.string.xr_probe_bind
        ProbeStage.TCP_TIMEOUT -> R.string.xr_probe_tcp_timeout
        ProbeStage.REFUSED -> R.string.xr_probe_refused
        ProbeStage.UNREACHABLE -> R.string.xr_probe_unreachable
        ProbeStage.TCP_OTHER -> R.string.xr_probe_tcp_other
        ProbeStage.NO_REPLY -> R.string.xr_probe_no_reply
        ProbeStage.RESET -> R.string.xr_probe_reset
        ProbeStage.TUNNEL -> R.string.xr_probe_tunnel
        ProbeStage.TLS_CERT -> R.string.xr_probe_tls_cert
        ProbeStage.TLS -> R.string.xr_probe_tls
        ProbeStage.HTTPS_TIMEOUT -> R.string.xr_probe_https_timeout
        ProbeStage.HTTP -> R.string.xr_probe_http
        ProbeStage.NATIVE -> R.string.xr_probe_native
        ProbeStage.NETWORK_CHANGED -> R.string.xr_probe_network_changed
        ProbeStage.REALITY -> R.string.xr_probe_reality
        ProbeStage.PROFILE_TLS -> R.string.xr_probe_profile_tls
        ProbeStage.EARLY_EOF -> R.string.xr_probe_early_eof
        ProbeStage.NO_SEND -> R.string.xr_probe_no_send
        ProbeStage.TLS_TIMEOUT -> R.string.xr_probe_tls_timeout
        ProbeStage.NO_REPLY_TIMEOUT -> R.string.xr_probe_no_reply_timeout
        ProbeStage.WRITE_CLOSED -> R.string.xr_probe_write_closed
    }

internal fun ProbeStage.probeMessage(quic: Boolean): Int = if (!quic) messageRes else when (this) {
    ProbeStage.NO_REPLY -> R.string.xr_probe_quic_no_reply
    ProbeStage.NO_REPLY_TIMEOUT -> R.string.xr_probe_quic_no_reply_timeout
    ProbeStage.NO_SEND -> R.string.xr_probe_quic_no_send
    ProbeStage.EARLY_EOF -> R.string.xr_probe_quic_closed
    ProbeStage.TCP_TIMEOUT, ProbeStage.REFUSED, ProbeStage.TCP_OTHER -> R.string.xr_probe_quic_failed
    else -> messageRes
}

internal fun ProbeResult.summary(quic: Boolean = false, format: (Int, Int) -> String): List<String> = buildList {
    val showTcp = !quic && tcpMs >= 0
    val times = buildList {
        if (dnsMs >= 0) add(format(R.string.xr_probe_dns_time, dnsMs))
        if (showTcp) add(format(R.string.xr_probe_tcp, tcpMs))
        if (elapsedMs > 0 || dnsMs >= 0 || showTcp) add(format(R.string.xr_probe_total, elapsedMs))
    }
    if (times.isNotEmpty()) add(times.joinToString(" · "))
    if (showTcp || sent > 0 || received > 0) {
        add(format(R.string.xr_probe_sent, sent) + " · " + format(R.string.xr_probe_received, received))
    }
    val connection = buildList {
        if (ipVersion == 4 || ipVersion == 6) add(format(R.string.xr_probe_ip, ipVersion))
        if (attempts > 0) add(format(if (quic) R.string.xr_probe_quic_attempts else R.string.xr_probe_attempts, attempts))
        if (httpStatus > 0) add(format(R.string.xr_probe_code, httpStatus))
    }
    if (connection.isNotEmpty()) add(connection.joinToString(" · "))
}
