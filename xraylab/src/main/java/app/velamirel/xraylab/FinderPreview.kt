package app.velamirel.xraylab

/** Apply the same publication policy before fetching and before offering to save a source. */
internal fun finderSource(raw: String): String {
    val source = try {
        SubscriptionHttp.source(raw)
    } catch (_: IllegalArgumentException) {
        throw FinderException(FinderError.INVALID)
    }
    // The general importer strips share labels. A published link must match exactly.
    if (source != raw || !FinderGithub.isRawLink(raw)) throw FinderException(FinderError.INVALID)
    return source
}

internal fun buildFinderPreview(
    overview: SubscriptionOverview,
    link: FinderLink,
    feed: FeedResponse,
    now: Long,
): FinderPreview {
    val source = finderSource(link.url)
    val report = feed.report
    val inlineExpiry = report.expiresAtSeconds ?: 0L
    if (feed.metadata.expiresAt in 1L..now || inlineExpiry in 1L..(now / 1000L)) {
        throw FinderException(FinderError.INVALID)
    }
    if (report.profiles.isEmpty()) throw FinderException(FinderError.NO_PROFILES)

    // Only the selected publication can enter the catalog. Its contents are preview data.
    val batch = TxtImport(profiles = emptyList(), sources = listOf(source), duplicates = 0, skipped = 0, happ = 0)
    val unique = report.profiles.distinct()
    val profiles = unique.take(Vless.MAX_PROFILES)
    val known = overview.profiles.toHashSet()
    val skipped = report.counts.entries.sumOf { (reason, count) ->
        when (reason) {
            ImportReason.COMMENT, ImportReason.DUPLICATE, ImportReason.LIMIT -> 0
            else -> count
        }
    }
    return FinderPreview(
        link = link,
        document = ProfileDocument(DocumentKind.TEXT, batch),
        capacity = overview.plan(batch),
        profiles = profiles,
        duplicateCount = (report.counts[ImportReason.DUPLICATE] ?: 0) + (report.profiles.size - unique.size),
        skipped = skipped,
        truncated = report.truncated || unique.size > Vless.MAX_PROFILES,
        newCount = profiles.count { it !in known },
    )
}
