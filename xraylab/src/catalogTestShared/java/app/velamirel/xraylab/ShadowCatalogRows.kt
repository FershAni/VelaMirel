package app.velamirel.xraylab

import com.google.gson.Gson

/** Synthetic-only model shared by host and isolated Android tests. */
internal object ShadowCatalogRows {
    private data class CandidateSource(
        val id: String,
        val source: String,
        val timestamp: Long,
        val profileCount: Int,
        val confirmedIndex: Int?,
        val confirmedAt: Long?,
        val attempts: Int,
        val retryAfter: Long,
        val metadata: FeedMetadata,
        val failure: SubscriptionFailure?,
        val serverRetryAfter: Long,
        val enabled: Boolean,
    )

    fun encode(catalog: SubscriptionCatalog): List<String> = buildList {
        val gson = Gson()
        add(catalog.entries.size.toString())
        for (entry in catalog.entries) {
            add(gson.toJson(CandidateSource(
                entry.id, entry.source, entry.timestamp, entry.profiles.size,
                entry.success?.let { entry.profiles.indexOf(it.profile) }, entry.success?.time,
                entry.attempts, entry.retryAfter, entry.metadata, entry.failure,
                entry.serverRetryAfter, entry.enabled,
            )))
            entry.profiles.forEach { add(it.subscriptionLink()) }
        }
    }

    fun decode(rows: List<String>): SubscriptionCatalog {
        val input = rows.iterator()
        val gson = Gson()
        val groups = input.next().toInt()
        check(groups in 1..8)
        return SubscriptionCatalog(List(groups) {
            val info = gson.fromJson(input.next(), CandidateSource::class.java)
            check(info.profileCount in 0..256)
            val profiles = List(info.profileCount) { requireNotNull(Vless.parseStoredLine(input.next())) }
            check((info.confirmedIndex == null) == (info.confirmedAt == null))
            val confirmed = info.confirmedIndex?.let { ConfirmedProfile(profiles[it], requireNotNull(info.confirmedAt)) }
            SubscriptionState(
                info.source, profiles, info.timestamp, confirmed, info.id, info.attempts, info.retryAfter,
                info.metadata, info.failure, info.serverRetryAfter, info.enabled,
            )
        }).also { check(!input.hasNext()) }
    }
}
