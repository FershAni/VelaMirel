package app.velamirel.xraylab

/** One-based text or YAML line (including blank lines) or entry index across JSON groups. */
internal data class SkippedLine(val line: Int, val reason: ImportReason)

/**
 * [total] counts classified non-blank lines or all structured entries. [skipped] is a bounded
 * sample, while [counts] covers each classified rejection. For fully verified text feeds,
 * [truncated] means a compatible profile was omitted; classification ends at the first one.
 * The fast text preview instead reports that it reached its profile limit.
 */
internal data class ImportReport(
    val profiles: List<Profile>,
    val total: Int,
    val skipped: List<SkippedLine>,
    val counts: Map<ImportReason, Int>,
    val truncated: Boolean,
    val json: Boolean = false,
    val singBox: Boolean = false,
    /** Positive Unix seconds from a provider's inline subscription-userinfo field. */
    val expiresAtSeconds: Long? = null,
    val clash: Boolean = false,
) {
    // The store can discard profile data before passing the report to the UI.
    val accepted: Int get() = total - counts.values.sum()
    val confirmedOverflow: Boolean get() = truncated && ImportReason.LIMIT in counts
    val partialTextCounts: Boolean get() = confirmedOverflow && !json && !clash

    override fun toString() =
        "ImportReport(total=$total, accepted=$accepted, counts=$counts, truncated=$truncated)"
}
