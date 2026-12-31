package app.velamirel.xraylab

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource

/** Both preview parsers already separate duplicates, skipped entries and catalog capacity. */
internal fun List<Profile>.protocolSummary(): String {
    val counts = groupingBy { it.security }.eachCount()
    fun count(key: String) = counts[key] ?: 0
    return buildList<String> {
        fun include(name: String, total: Int) {
            if (total > 0) add("$name × $total")
        }
        include("VLESS", count("tls") + count("reality"))
        include("VMess", count("vmess"))
        include("Trojan", count("trojan"))
        include("Shadowsocks", count("shadowsocks"))
        include("Hysteria 2", count("hysteria2"))
    }.joinToString(", ")
}

@Composable
internal fun Profile.connectionLabel(): String {
    val label = when {
        security == "vmess" && !usesRelayTls -> stringResource(R.string.xr_vmess_no_tls, protocolLabel)
        hasDormantQuic -> stringResource(R.string.xr_quic_saved, protocolLabel)
        else -> protocolLabel
    }
    return if (slowFirstWrite) stringResource(R.string.xr_slow_first_write, label) else label
}

/** Shared by the server list and the active connection. Never include raw options. */
internal val Profile.protocolLabel: String
    get() {
        val label = when (security) {
            "vmess" -> "VMess · ${network.uppercase()} · ${if (usesRelayTls) "TLS" else "AEAD"}"
            "trojan" -> "Trojan · ${network.uppercase()} · TLS"
            "shadowsocks" -> "Shadowsocks · TCP/UDP"
            "hysteria2" -> "Hysteria 2 · QUIC"
            else -> "VLESS · ${network.uppercase()} · ${security.uppercase()}"
        }
        return if (hasFinalMask) "$label · fm" else label
    }

/** Flows can arrive in either order. Suppress stale success during stop, rechecks or handover. */
internal fun AutoStage.visibleStage(state: LabState, live: LiveState): AutoStage? = when {
    state == LabState.IDLE || state == LabState.STOPPING || this == AutoStage.IDLE -> null
    state == LabState.ERROR -> takeIf { it == AutoStage.EXHAUSTED || it == AutoStage.ERROR || it == AutoStage.PORTAL }
    this != AutoStage.CONNECTED -> this
    state == LabState.RUNNING && live == LiveState.VERIFIED -> this
    live == LiveState.RECONNECTING -> AutoStage.RECONNECTING
    live == LiveState.LIMITED -> AutoStage.DEGRADED
    else -> AutoStage.VERIFYING
}

internal fun AutoStage.showsRestoration(before: Int?, after: Int?, restored: Int, degraded: Int): Boolean =
    this == AutoStage.CONNECTED && before != null && before >= 0 && after == ProofTarget.entries.size && restored > 0 &&
        after - before >= restored && degraded == 0

internal val AutoStage.stageMessageRes: Int get() = when (this) {
    AutoStage.IDLE -> R.string.xa_title
    AutoStage.ANALYZING -> R.string.xa_analyzing
    AutoStage.WAITING -> R.string.xa_waiting
    AutoStage.PORTAL -> R.string.xa_portal
    AutoStage.SEARCHING -> R.string.xa_searching
    AutoStage.VERIFYING -> R.string.xr_vpn_checking
    AutoStage.CONNECTED -> R.string.xa_connected
    AutoStage.DEGRADED -> R.string.xa_degraded
    AutoStage.RECONNECTING -> R.string.xr_vpn_reconnecting
    AutoStage.EXHAUSTED -> R.string.xa_exhausted
    AutoStage.ERROR -> R.string.xr_not_started
}

internal val NetworkEnvironmentState.networkMessageRes: Int get() = when (this) {
    NetworkEnvironmentState.NO_NETWORK -> R.string.xa_waiting
    NetworkEnvironmentState.CONNECTING_NETWORK -> R.string.xa_acquiring
    NetworkEnvironmentState.CAPTIVE_PORTAL -> R.string.xa_portal
    NetworkEnvironmentState.NORMAL -> R.string.xa_normal
    NetworkEnvironmentState.PARTIALLY_AVAILABLE -> R.string.xa_partial
    NetworkEnvironmentState.LIMITED_CONNECTIVITY -> R.string.xa_limited
    NetworkEnvironmentState.SEVERE_RESTRICTIONS -> R.string.xa_severe
    NetworkEnvironmentState.DNS_FAILURE -> R.string.xa_dns
    NetworkEnvironmentState.UNSTABLE -> R.string.xa_unstable
    NetworkEnvironmentState.UNKNOWN -> R.string.xa_unknown
}

internal fun LabState.connectionMessage(live: LiveState): Int? = when (this) {
    LabState.IDLE, LabState.ERROR -> null
    LabState.STOPPING -> R.string.xr_stopping
    LabState.STARTING -> if (live == LiveState.RECONNECTING) R.string.xr_vpn_reconnecting else R.string.xr_starting
    LabState.RUNNING -> when (live) {
        LiveState.IDLE -> R.string.xr_running
        LiveState.RECONNECTING -> R.string.xr_vpn_reconnecting
        LiveState.CHECKING -> R.string.xr_vpn_checking
        LiveState.VERIFIED -> R.string.xr_vpn_verified
        LiveState.LIMITED -> R.string.xr_vpn_limited
    }
}

internal val AutoProgress.needsSource: Boolean get() = stage == AutoStage.EXHAUSTED && total == 0

internal fun LabState.canRecheck(live: LiveState, progress: AutoProgress? = null): Boolean =
    this == LabState.RUNNING && progress?.needsSource != true &&
        (live == LiveState.VERIFIED || live == LiveState.LIMITED)

internal data class RecoveryPrompt(val explanation: Int, val retry: Int? = null)

/** A failed probe alone does not establish that the TUN is holding traffic. */
internal fun LabState.recoveryPrompt(live: LiveState, progress: AutoProgress, fault: HybridFault?): RecoveryPrompt? = when {
    this != LabState.RUNNING -> null
    fault != null -> RecoveryPrompt(R.string.hybrid_paused)
    live != LiveState.LIMITED -> null
    progress.stage == AutoStage.EXHAUSTED && progress.holdingRoute ->
        if (progress.needsSource) RecoveryPrompt(R.string.xa_no_source)
        else RecoveryPrompt(R.string.xa_held, R.string.xa_continue)
    else -> RecoveryPrompt(R.string.xr_vpn_limited, R.string.xr_vpn_recheck.takeIf { canRecheck(live, progress) })
}

// A combined notice can contain both text links and structured entries.
internal fun ImportReason.labelRes(json: Boolean?): Int = when (this) {
    ImportReason.COMMENT -> R.string.xr_reason_comment
    ImportReason.GRPC -> R.string.xr_reason_grpc
    ImportReason.PACKET_ENCODING -> R.string.xr_reason_encoding
    ImportReason.MALFORMED -> when (json) {
        true -> R.string.xr_json_malformed
        false -> R.string.xr_reason_malformed
        null -> R.string.xr_entry_malformed
    }
    ImportReason.UNSUPPORTED_PROTOCOL -> R.string.xr_reason_protocol
    ImportReason.VMESS -> R.string.xr_reason_vmess
    ImportReason.TROJAN -> R.string.xr_reason_trojan
    ImportReason.SHADOWSOCKS -> R.string.xr_reason_shadowsocks
    ImportReason.SS_LOOPBACK -> R.string.xr_reason_ss_loopback
    ImportReason.SS_NUMERIC -> R.string.xr_reason_ss_numeric
    ImportReason.SS_LABEL_ONLY -> R.string.xr_reason_ss_label_only
    ImportReason.SS_NUMBER_FIELD -> R.string.xr_reason_ss_number_field
    ImportReason.MASK_DELAY -> R.string.xr_reason_mask_delay
    ImportReason.SS_LOCAL -> R.string.xr_reason_ss_local
    ImportReason.SS_RESERVED -> R.string.xr_reason_ss_reserved
    ImportReason.SS_CREDENTIAL -> R.string.xr_reason_ss_credential
    ImportReason.SS_PLUGIN -> R.string.xr_reason_ss_plugin
    ImportReason.SS_METHOD -> R.string.xr_reason_ss_method
    ImportReason.HYSTERIA -> R.string.xr_reason_hysteria
    ImportReason.HYSTERIA2 -> R.string.xr_reason_hysteria2
    ImportReason.HYSTERIA2_INSECURE -> R.string.xr_reason_hysteria2_insecure
    ImportReason.HYSTERIA2_OBFS -> R.string.xr_reason_hysteria2_obfs
    ImportReason.TUIC -> R.string.xr_reason_tuic
    ImportReason.WIREGUARD -> R.string.xr_reason_wireguard
    ImportReason.SOCKS -> R.string.xr_reason_socks
    ImportReason.HTTP_PROXY -> R.string.xr_reason_http_proxy
    ImportReason.ANYTLS -> R.string.xr_reason_anytls
    ImportReason.MIERU -> R.string.xr_reason_mieru
    ImportReason.NAIVE -> R.string.xr_reason_naive
    ImportReason.SELECTOR -> R.string.xr_reason_selector
    ImportReason.LOOPBACK -> R.string.xr_reason_loopback
    ImportReason.UNSUPPORTED_TRANSPORT -> R.string.xr_reason_transport
    ImportReason.DIRECT_OUTBOUND -> R.string.xr_reason_direct_outbound
    ImportReason.BLOCK_OUTBOUND -> R.string.xr_reason_block_outbound
    ImportReason.DNS_OUTBOUND -> R.string.xr_reason_dns_outbound
    ImportReason.FINAL_MASK -> R.string.xr_reason_final_mask
    ImportReason.MASK_INVALID -> R.string.xr_reason_mask_invalid
    ImportReason.MASK_UNKNOWN -> R.string.xr_reason_mask_unknown
    ImportReason.MASK_HANDLER -> R.string.xr_reason_mask_handler
    ImportReason.MASK_TRANSPORT -> R.string.xr_reason_mask_transport
    ImportReason.MASK_SETTINGS -> R.string.xr_reason_mask_settings
    ImportReason.HAPP_LIMITED -> R.string.xr_reason_happ_limited
    ImportReason.HAPP_VERSION -> R.string.xr_reason_happ_version
    ImportReason.HAPP_MALFORMED -> R.string.xr_reason_happ_malformed
    ImportReason.UNSUPPORTED_OPTION -> R.string.xr_reason_option
    ImportReason.UNSUPPORTED_VALUE -> R.string.xr_reason_value
    ImportReason.UNSAFE -> R.string.xr_reason_unsafe
    ImportReason.DUPLICATE -> R.string.xr_reason_duplicate
    ImportReason.TOO_LONG -> if (json == false) R.string.xr_reason_too_long else R.string.xr_json_too_long
    ImportReason.LIMIT -> if (json == null) R.string.xr_catalog_limit else R.string.xr_reason_limit
}

internal data class ImportDetail(val reason: ImportReason, val count: Int, val lines: List<String>)

internal fun ImportReport.details(): List<ImportDetail> {
    val numbers = skipped.groupBy({ it.reason }, { it.line })
    // Counts include all skipped entries, even for reasons with no sampled numbers.
    return counts.filterValues { it > 0 }.entries.sortedByDescending { it.value }.map { (reason, count) ->
        val lines = numbers[reason].orEmpty()
        val ranges = buildList {
            var start = 0
            while (start < lines.size) {
                var end = start
                while (end < lines.lastIndex && lines[end + 1] == lines[end] + 1) end++
                add(if (start == end) lines[start].toString() else "${lines[start]}–${lines[end]}")
                start = end + 1
            }
        }
        // Keep each focus stop short enough to read on TV with the remote.
        ImportDetail(reason, count, ranges.chunked(12) { it.joinToString(", ") })
    }
}
