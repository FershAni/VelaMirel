package app.velamirel.xraylab

internal const val MANUAL_SERVER_PAGE_SIZE = 100

internal data class ManualServerPage<T>(
    val items: List<T>,
    val startIndex: Int,
    val pageIndex: Int,
    val pageCount: Int,
    val total: Int,
) {
    val hasPrevious get() = pageIndex > 0
    val hasNext get() = pageIndex + 1 < pageCount
}

/** A zero-based view of an ordered manual list; does not change catalog or search eligibility. */
internal fun <T> manualServerPage(items: List<T>, requestedPage: Int): ManualServerPage<T> {
    val total = items.size
    if (total == 0) return ManualServerPage(emptyList(), 0, 0, 0, 0)
    val pageCount = (total - 1) / MANUAL_SERVER_PAGE_SIZE + 1
    val pageIndex = requestedPage.coerceIn(0, pageCount - 1)
    val startIndex = pageIndex * MANUAL_SERVER_PAGE_SIZE
    val endExclusive = startIndex + minOf(total - startIndex, MANUAL_SERVER_PAGE_SIZE)
    return ManualServerPage(items.subList(startIndex, endExclusive).toList(), startIndex, pageIndex, pageCount, total)
}
