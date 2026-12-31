package app.velamirel.xraylab

import androidx.activity.ComponentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import java.io.File
import javax.crypto.KeyGenerator

/** Opt-in Robolectric fixture. No live catalog, DNS, HTTP or VPN services. */
fun installHubFixture(
    owner: ComponentActivity, profileCount: Int = 6, confirmedProfileNumber: Int? = null,
    failFirstFeed: Boolean = false,
    extraFeedLines: List<String> = emptyList(),
): () -> Unit {
    val now = System.currentTimeMillis()
    val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
    val file = SubscriptionFile(File(owner.cacheDir, "test-fixture-${java.util.UUID.randomUUID()}"), { key }) { from, to -> java.nio.file.Files.move(File(from).toPath(), File(to).toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING) }
    val addresses = listOf("rome", "amsterdam", "paris", "warsaw", "vienna", "helsinki")
        .take(profileCount) + (7..profileCount).map { "pager-${it.toString().padStart(3, '0')}" }
    val profiles = addresses.map { host ->
        parseSubscriptionReport("vless://00000000-0000-4000-8000-000000000001@$host.example:443?security=tls").profiles.single()
    }
    val confirmed = confirmedProfileNumber?.let { ConfirmedProfile(profiles[it - 1], now) }
    file.saveCatalog(SubscriptionCatalog(listOf(
        SubscriptionState("https://first.example/list", profiles.take(3), now, id = "first",
            success = confirmed?.takeIf { it.profile in profiles.take(3) },
            metadata = FeedMetadata(title = "Основная", expiresAt = now + 17 * 86400000L,
                usedBytes = 18_400_000_000L, limitBytes = 50_000_000_000L)),
        SubscriptionState("https://second.example/list", profiles.drop(3), now, id = "second",
            success = confirmed?.takeIf { it.profile in profiles.drop(3) },
            metadata = FeedMetadata(title = "Резервная")),
    )))
    val offline = java.util.concurrent.atomic.AtomicBoolean(failFirstFeed)
    val retry = java.util.concurrent.atomic.AtomicLong()
    val store = SubscriptionStore(file, { true }, {}, System::currentTimeMillis, {},
        fetch = {
            if (offline.get() && it.startsWith("https://first.example/")) throw java.io.IOException()
            val profile = "vless://00000000-0000-4000-8000-000000000001@new.example:443?security=tls"
            parseSubscriptionReport((listOf(profile) + extraFeedLines).joinToString("\n"))
        },
        queueRecovery = { stamp -> retry.set(stamp); true })
    ViewModelProvider(owner, object : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            check(modelClass == XrayViewModel::class.java)
            return XrayViewModel(owner.application, store) as T
        }
    })[XrayViewModel::class.java]
    return {
        offline.set(false)
        check(store.recoverNetworkFailures(retry.get()).refreshed == 1)
    }
}
