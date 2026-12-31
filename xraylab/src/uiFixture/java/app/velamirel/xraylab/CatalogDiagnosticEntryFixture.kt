package app.velamirel.xraylab

import androidx.activity.ComponentActivity
import androidx.compose.runtime.Composable
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.concurrent.ConcurrentLinkedQueue
import javax.crypto.KeyGenerator
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** UI-fixture source set only. No configured endpoint or production store is accessed. */
class CatalogDiagnosticEntryFixture(owner: ComponentActivity, profileCount: Int = 2) : AutoCloseable {
    private val dir = Files.createTempDirectory(owner.cacheDir.toPath(), "diagnostic-entry-")
    private val disk = dir.resolve("catalog").toFile()
    private val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
    private val stores = List(2) { ViewModelStore() }
    private var barrier: CompletableDeferred<Unit>? = null
    private val inspectedHosts = ConcurrentLinkedQueue<String>()
    @Volatile var calls = 0
        private set
    private val baseline: ByteArray
    private val vm: XrayViewModel
    private val competitor: XrayViewModel

    init {
        val file = SubscriptionFile(disk, { key }) { from, to ->
            Files.move(File(from).toPath(), File(to).toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
        val profiles = (1..profileCount).map {
            requireNotNull(Vless.parseStoredLine(
                "vless://00000000-0000-4000-8000-000000000001@edge-$it.example:443?security=tls",
            ))
        }
        file.saveCatalog(SubscriptionCatalog(listOf(SubscriptionState(
            "", profiles, System.currentTimeMillis(), id = "synthetic",
        ))))
        baseline = disk.readBytes()
        val store = SubscriptionStore(file, { true }, {}, System::currentTimeMillis, {},
            fetch = { error("Fixture must never fetch a subscription") })
        val factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                check(modelClass == XrayViewModel::class.java)
                return XrayViewModel(owner.application, store, catalogProbe = { profile ->
                    inspectedHosts.add(profile.host)
                    calls++
                    barrier?.let { gate -> withContext(NonCancellable) { gate.await() } }
                    ProbeResult(ProbeStage.SUCCESS, sent = 1, received = 1, httpStatus = 204)
                }) as T
            }
        }
        vm = ViewModelProvider(stores[0], factory)[XrayViewModel::class.java]
        competitor = ViewModelProvider(stores[1], factory)[XrayViewModel::class.java]
    }

    val ready get() = vm.loaded && competitor.loaded
    val phase get() = vm.catalogDiagnostic?.stage?.name
    val attempted get() = vm.catalogDiagnostic?.summary?.attempted
    val exchanges get() = vm.catalogDiagnostic?.summary?.exchanges

    @Composable fun Panel() = CatalogDiagnosticPanel(vm, enabled = true)

    val checked get() = vm.catalogDiagnostic?.checked
    val catalogTotal get() = vm.catalogDiagnostic?.catalogTotal
    val canContinue get() = vm.catalogDiagnostic?.canContinue == true
    val inspected get() = inspectedHosts.toList()
    fun start() = vm.startCatalogDiagnostics()
    fun continueChecks() = vm.continueCatalogDiagnostics()
    fun cancel() = vm.cancelCatalogDiagnostics()
    fun refuseCompetingConsent() = !competitor.requestConsent(automatic = true, extended = false)
    fun verifyConsentReleased(): Boolean {
        if (!competitor.requestConsent(automatic = true, extended = false)) return false
        competitor.consent(ConsentResult.DENIED)
        return true
    }

    fun blockProbe() { barrier = CompletableDeferred() }
    fun releaseProbe() { barrier?.complete(Unit) }
    fun unchanged() = baseline.contentEquals(disk.readBytes())

    override fun close() {
        releaseProbe()
        stores.forEach(ViewModelStore::clear)
        check(Files.deleteIfExists(disk.toPath()))
        Files.delete(dir)
    }
}
