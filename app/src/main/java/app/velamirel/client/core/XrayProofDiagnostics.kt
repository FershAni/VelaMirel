package app.velamirel.client.core

/** A bounded ring with a prefix restored from disk. All access uses VelaNative's existing ringLock. */
internal class DiagnosticLogRing(private val capacity: Int) {
    private val lines = ArrayDeque<String>(capacity)
    private var restored = 0

    fun append(line: String) {
        if (lines.size == capacity) {
            lines.removeFirst()
            if (restored > 0) restored--
        }
        lines.addLast(line)
    }

    fun prependRestored(tail: List<String>) {
        val live = lines.drop(restored)
        clear()
        tail.takeLast(capacity).forEach(lines::addLast)
        restored = lines.size
        live.forEach(::append)
    }

    fun clear() {
        lines.clear()
        restored = 0
    }

    fun snapshot() = lines.toList()
    fun snapshotForAnalysis() = DiagnosticLogSnapshot(snapshot(), restored)
}

internal data class DiagnosticLogSnapshot(val logs: List<String>, val processStartIndex: Int)

private val proofHeader = Regex(
    """^\[[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}] \[APP/xray] """ +
        """(?:auto session=[0-9]+ attempt=[0-9]+ engine=xray )?vpn stage=([A-Z_]+)(?: |$)""",
)
private val dnsOnlyFields = Regex(
    """route=true dns=false confidence=LOW baseline=(?:true|false) control=0/TIMEOUT body=0/TIMEOUT rx=0 """ +
        """before=[0-9]+ now=0 restored=0 preserved=0 degraded=[0-9]+ unchanged=[0-9]+ total_ms=[0-9]+ """ +
        """timeout_phase_control=DNS timeout_phase_body=DNS""",
)
private val dnsOnlyStages = setOf("INTERNET_UNAVAILABLE", "ACCESS_UNCHANGED", "ACCESS_DEGRADED")
private val downloadIssueFields = Regex(
    """route=true dns=true confidence=MODERATE baseline=(?:true|false) control=204/NONE """ +
        """body=(?:([1-5][0-9]{2})/HTTP rx=0|200/CONTENT rx=(?:-1|[0-9]+)|(0/TIMEOUT) rx=0) """ +
        """before=[0-9]+ now=1 restored=[0-9]+ preserved=[0-9]+ degraded=[0-9]+ unchanged=[0-9]+ total_ms=[0-9]+""",
)

/** Describes a recorded failure only. Never used to determine current VPN connectivity. */
internal sealed interface XrayProofIssue {
    data object DnsTimeout : XrayProofIssue
    data class DownloadHttp(val status: Int) : XrayProofIssue
    data object DownloadContent : XrayProofIssue
    data object DownloadTimeout : XrayProofIssue
}

/** Processes ring order, not wall-clock order. Stops at the newest proof, even if its fields are unknown. */
internal fun latestXrayProofIssue(logs: List<String>, processStartIndex: Int = 0): XrayProofIssue? {
    if (processStartIndex !in 0..logs.size) return null
    for (index in logs.lastIndex downTo processStartIndex) {
        val line = logs[index]
        val header = proofHeader.find(line) ?: continue
        val stage = header.groupValues[1]
        if (stage == "CONFIRM_NOT_SAVED") continue // Store result, never a proof.
        val fields = line.substring(header.range.last + 1)
        if (stage in dnsOnlyStages && dnsOnlyFields.matches(fields)) return XrayProofIssue.DnsTimeout
        if (stage != "PARTIAL_CONNECTIVITY" && stage != "ACCESS_DEGRADED") return null
        val suffix = " timeout_phase_body=HTTPS"
        val result = downloadIssueFields.matchEntire(fields.removeSuffix(suffix)) ?: return null
        if (result.groups[2] != null) return XrayProofIssue.DownloadTimeout.takeIf { fields.endsWith(suffix) }
        if (fields.endsWith(suffix)) return null
        val status = result.groups[1]?.value?.toInt() ?: return XrayProofIssue.DownloadContent
        return if (status == 200) null else XrayProofIssue.DownloadHttp(status)
    }
    return null
}
