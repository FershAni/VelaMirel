package app.velamirel.xraylab

import android.content.Intent
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/** Opt-in Compose fixture. Only in-memory data and UI callbacks, with no store or network client. */
class FinderFixture {
    private fun profile(host: String) = parseSubscriptionReport(
        "vless://00000000-0000-4000-8000-000000000001@$host.example:443?security=tls",
    ).profiles.single()

    private val catalog = SubscriptionOverview(SubscriptionCatalog(listOf(
        SubscriptionState("https://demo.example/list", listOf(profile("berlin"), profile("paris")),
            timestamp = 1L, id = "demo", metadata = FeedMetadata(title = "Основная")),
    )))
    private val repository = FinderRepo("demo/vela-list", "main", 12, "2026-01-10", false)
    private val link = FinderLink("Северная Европа", "https://preview.example/list")
    private val initial = FinderState(
        network = TunnelNetworks.Transport.WIFI,
        sources = catalog.sources,
        profiles = FinderIndex.list(catalog, null, "", FinderFilter.ALL, FinderReport()),
    )
    private var state by mutableStateOf(initial)
    private var opened by mutableStateOf(false)
    var enabled by mutableStateOf(true)
    val query get() = state.query
    val publicQuery get() = state.publicQuery
    val searched get() = state.searched
    var additions = 0
        private set
    var checks = 0
        private set

    fun block() {
        state = state.copy(blocked = true)
    }

    @Composable
    fun Render(intent: Intent) {
        VelaImportTheme(intent) {
            if (opened) FinderDialog(state, ::handle)
            else FinderEntry(enabled) { opened = true }
        }
    }

    private fun handle(action: FinderAction) {
        when (action) {
            FinderAction.Close -> opened = false
            is FinderAction.Tab -> state = initial.copy(tab = action.tab, blocked = state.blocked)
            is FinderAction.Query -> if (state.tab == FinderTab.GITHUB && state.preview == null) {
                state = state.copy(publicQuery = action.text)
            } else {
                val hits = FinderIndex.list(catalog, state.preview, action.text, state.filter, state.report)
                state = state.copy(query = action.text, profiles = hits, matched = hits)
            }
            FinderAction.Check -> {
                checks++
                state = state.copy(work = FinderWork.CHECK, total = state.matched.size)
            }
            FinderAction.Cancel -> state = state.copy(work = FinderWork.IDLE)
            FinderAction.Search -> state = state.copy(repos = listOf(repository), searched = true)
            is FinderAction.Open -> state = state.copy(repo = action.repo, links = listOf(link))
            is FinderAction.Preview -> {
                val batch = TxtImport(emptyList(), listOf(action.link.url), 0, 0, 0)
                val preview = FinderPreview(
                    action.link, ProfileDocument(DocumentKind.TEXT, batch), catalog.plan(batch),
                    listOf(profile("helsinki")), duplicateCount = 0, skipped = 0, truncated = false, newCount = 1,
                )
                val hits = FinderIndex.list(catalog, preview, "", FinderFilter.ALL, FinderReport())
                state = state.copy(preview = preview, profiles = hits, matched = hits)
            }
            FinderAction.Add -> additions++
            else -> error("Unexpected finder action: ${action.javaClass.simpleName}")
        }
    }
}
