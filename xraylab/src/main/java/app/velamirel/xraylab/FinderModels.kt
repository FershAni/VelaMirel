package app.velamirel.xraylab

internal enum class FinderTab { MINE, GITHUB }
internal enum class FinderOrder { RELEVANCE, RECENT, STARS }
internal enum class FinderFilter { ALL, PASSED, NEW }
internal enum class FinderWork { IDLE, SEARCH, LINKS, PREVIEW, CHECK }
internal enum class FinderError {
    NONE, OFFLINE, VPN, CHANGED, LIMIT, UNAVAILABLE, MISSING, FORMAT, INVALID, NO_LINKS, NO_PROFILES, BUSY, BAD_QUERY, CANCELLED,
}
internal enum class FinderDirect { UNKNOWN, PASSED, FAILED }

internal class FinderException(val reason: FinderError) : Exception()

/** Only typed failures cross the UI boundary. An exception message can contain the source URL. */
internal fun Exception.finderError(work: FinderWork): FinderError = when (this) {
    is FinderException -> if (work == FinderWork.PREVIEW && reason == FinderError.NO_PROFILES) {
        FinderError.FORMAT
    } else reason
    is RefreshRefused -> when (failure) {
        SubscriptionFailure.MISSING -> FinderError.MISSING
        SubscriptionFailure.INVALID -> if (work == FinderWork.PREVIEW) FinderError.FORMAT else FinderError.INVALID
        SubscriptionFailure.RATE_LIMIT -> FinderError.LIMIT
        else -> FinderError.UNAVAILABLE
    }
    else -> FinderError.UNAVAILABLE
}

internal data class FinderRepo(
    val name: String, val branch: String, val stars: Int, val updated: String, val marked: Boolean,
)
internal data class FinderLink(val title: String, val url: String) {
    override fun toString() = "FinderLink()"
}
internal data class FinderHit(
    val profile: Profile, val number: Int, val sources: List<Int> = emptyList(),
    val known: Boolean = false, val country: String? = null,
)
internal data class FinderCheck(val passed: Boolean, val ms: Int)
internal data class FinderReport(
    val direct: FinderDirect = FinderDirect.UNKNOWN,
    val results: Map<Profile, FinderCheck> = emptyMap(),
)
internal class FinderPreview(
    val link: FinderLink, val document: ProfileDocument, val capacity: ImportCapacity,
    val profiles: List<Profile>, val duplicateCount: Int, val skipped: Int, val truncated: Boolean, val newCount: Int,
)

internal data class FinderState(
    val tab: FinderTab = FinderTab.MINE,
    val query: String = "",
    val publicQuery: String = "",
    val order: FinderOrder = FinderOrder.RELEVANCE,
    val filter: FinderFilter = FinderFilter.ALL,
    val sources: List<SourceRow> = emptyList(),
    val profiles: List<FinderHit> = emptyList(),
    val matched: List<FinderHit> = profiles,
    val repos: List<FinderRepo> = emptyList(),
    val searched: Boolean = false,
    val repo: FinderRepo? = null,
    val links: List<FinderLink> = emptyList(),
    val preview: FinderPreview? = null,
    val report: FinderReport = FinderReport(),
    val network: TunnelNetworks.Transport? = null,
    val blocked: Boolean = false,
    val work: FinderWork = FinderWork.IDLE,
    val progress: Int = 0,
    val total: Int = 0,
    val error: FinderError = FinderError.NONE,
) {
    val busy get() = work != FinderWork.IDLE
    val canSelect get() = tab == FinderTab.MINE && !busy && !blocked
    val canCheck get() = !busy && network != null && !blocked
    override fun toString() = "FinderState(tab=$tab, work=$work)"
}

internal sealed interface FinderAction {
    data object Back : FinderAction
    data object Close : FinderAction
    data class Tab(val tab: FinderTab) : FinderAction
    class Query(val text: String) : FinderAction
    data class Order(val order: FinderOrder) : FinderAction
    data class Filter(val filter: FinderFilter) : FinderAction
    data object Search : FinderAction
    data class Open(val repo: FinderRepo) : FinderAction
    data class Preview(val link: FinderLink) : FinderAction
    data object Check : FinderAction
    data object Cancel : FinderAction
    data class Select(val hit: FinderHit) : FinderAction
    data object Add : FinderAction
}
