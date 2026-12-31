package app.velamirel.xraylab

import android.content.Context
import androidx.activity.ComponentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.KeyGenerator

/** Opt-in UI fixture: real isolated catalog, synthetic records, fake HTTPS result. */
class ShareJourneyFixture(context: Context, response: String? = null) {
    private val persistence = File(context.cacheDir, "share-journey-" + UUID.randomUUID())
    private val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
    private val fetchCount = AtomicInteger()
    private val writeCount = AtomicInteger()
    val syntheticSource = "https://fixture.example/new"
    private val originalSource = "https://fixture.example/original"
    private val file = SubscriptionFile(persistence, { key }) { from, to ->
        Files.move(File(from).toPath(), File(to).toPath(), StandardCopyOption.REPLACE_EXISTING)
        writeCount.incrementAndGet()
    }

    private fun report(host: String) = parseSubscriptionReport(
        "vless://00000000-0000-4000-8000-000000000001@$host.example:443?security=tls",
    )

    init {
        file.saveCatalog(SubscriptionCatalog(listOf(SubscriptionState(
            originalSource, report("original").profiles, System.currentTimeMillis(), id = "fixture",
        ))))
    }

    private val originalBytes = persistence.readBytes()
    private val initialWrites = writeCount.get()
    private val store = SubscriptionStore(file, { true }, {}, System::currentTimeMillis, {}, fetch = { source ->
        fetchCount.incrementAndGet()
        check(source == syntheticSource)
        response?.let { parseSubscriptionReport(it) } ?: report("new")
    })

    val fetches get() = fetchCount.get()
    val writes get() = writeCount.get() - initialWrites
    val untouched get() = persistence.readBytes().contentEquals(originalBytes)
    val sourceURLs get() = file.readCatalog().entries.map { it.source }
    val importedProfiles get() = file.readCatalog().entries.single { it.source == syntheticSource }.profiles.size
    val sessionIdle get() = XrayEngine.state.value == LabState.IDLE

    private lateinit var vm: XrayViewModel
    val ready get() = ::vm.isInitialized && vm.loaded

    fun install(owner: ComponentActivity) {
        vm = ViewModelProvider(owner, object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                check(modelClass == XrayViewModel::class.java)
                return XrayViewModel(owner.application, store) as T
            }
        })[XrayViewModel::class.java]
    }
}
