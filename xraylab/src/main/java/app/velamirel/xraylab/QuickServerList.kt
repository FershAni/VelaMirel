package app.velamirel.xraylab

import android.content.Context
import android.text.format.DateFormat
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Date

@Composable
internal fun CatalogTabs(showServers: Boolean, switch: () -> Unit) {
    Row(Modifier.fillMaxWidth().selectableGroup().padding(bottom = 8.dp)) {
        for (servers in listOf(true, false)) {
            val selected = showServers == servers
            Column(
                Modifier.weight(1f).testTag(if (servers) "hub_tab_servers" else "hub_tab_subscriptions")
                    .hubFocus()
                    .selectable(selected, role = Role.Tab) { if (!selected) switch() },
            ) {
                Box(Modifier.fillMaxWidth().heightIn(min = 48.dp), contentAlignment = Alignment.Center) {
                    Text(stringResource(if (servers) R.string.xd_servers else R.string.xr_sources),
                        color = if (selected) colors.primary else colors.onSurfaceVariant,
                        fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
                        maxLines = 1, softWrap = false,
                        fontSize = with(androidx.compose.ui.platform.LocalDensity.current) {
                            14.sp.toDp().coerceAtMost(18.dp).toSp()
                        },
                        textAlign = TextAlign.Center)
                }
                Box(Modifier.fillMaxWidth().height(2.dp).background(if (selected) colors.primary else colors.outlineVariant))
            }
        }
    }
}

@Composable
internal fun QuickReading(ping: QuickPing) {
    val text = when {
        ping.ms != null -> stringResource(R.string.hub_ms, ping.ms)
        ping.timeout -> stringResource(R.string.qs_out)
        else -> stringResource(R.string.qs_error)
    }
    Text(text, color = if (ping.ms != null) colors.primary else colors.onSurfaceVariant,
        style = MaterialTheme.typography.bodyMedium)
}

internal data class ServerCriteria(
    val query: String = "",
    val country: String? = null,
    val protocol: String? = null,
    val available: Boolean = false,
    val favorites: Boolean = false,
    val byPing: Boolean = false,
)

private val Profile.protocolName get() = protocolLabel.substringBefore(" · ")

internal class ServerFilters(private val context: Context) {
    var criteria by mutableStateOf(ServerCriteria())
    var countries by mutableStateOf(emptyMap<Profile, String>())
        private set
    private var keys by mutableStateOf(emptyMap<Profile, String>())
    private var saved by mutableStateOf(emptySet<String>())
    private val preferences get() = context.getSharedPreferences("xray_favorites", Context.MODE_PRIVATE)

    suspend fun load(catalog: SubscriptionOverview) {
        // Row IDs only survive one VM. Store a digest of the full identity so shared hosts stay distinct.
        val (ids, regions, favorites) = withContext(Dispatchers.Default) {
            val ids = catalog.profiles.associateWith { it.catalogKey() }
            val regions = FinderIndex.list(catalog, null, "", FinderFilter.ALL, FinderReport())
                .mapNotNull { hit -> hit.country?.let { hit.profile to it } }.toMap()
            Triple(ids, regions, preferences.getStringSet("ids", emptySet()).orEmpty().toSet())
        }
        saved = favorites
        countries = regions
        keys = ids
    }

    @Composable
    fun Favorite(profile: Profile) {
        val key = keys[profile]
        val checked = key != null && key in saved
        val label = stringResource(R.string.qs_favorite, profile.host, profile.port)
        IconToggleButton(checked, enabled = key != null, onCheckedChange = { add ->
            if (key != null) {
                saved = if (add) saved + key else saved - key
                preferences.edit().putStringSet("ids", saved).apply()
            }
        }) {
            Text(if (checked) "★" else "☆", Modifier.clearAndSetSemantics { contentDescription = label },
                fontSize = 24.sp, color = if (checked) colors.primary else colors.onSurfaceVariant)
        }
    }

    @Composable
    fun visible(vm: XrayViewModel): List<Profile> {
        val all = vm.profiles
        val f = criteria
        if (f == ServerCriteria()) return all
        return remember(all, f, vm) {
            derivedStateOf {
                val results = vm.quickResults
                val term = f.query.trim()
                val matches = all.filter { p ->
                    (!f.available || results[p]?.ms != null) &&
                        (!f.favorites || keys[p] in saved) &&
                        (f.country == null || countries[p] == f.country) &&
                        (f.protocol == null || p.protocolName == f.protocol) &&
                        (term.isEmpty() || "${p.host}:${p.port} ${p.protocolLabel} ${countries[p].orEmpty()}"
                            .contains(term, ignoreCase = true))
                }
                if (f.byPing) matches.sortedBy { results[it]?.ms ?: Int.MAX_VALUE } else matches
            }
        }.value
    }
}

@Composable
internal fun rememberServerFilters(vm: XrayViewModel): ServerFilters {
    val app = LocalContext.current.applicationContext
    val catalog = vm.finderCatalog
    val filters = remember(catalog) { ServerFilters(app) }
    LaunchedEffect(filters) { filters.load(catalog) }
    return filters
}

@Composable
private fun Option(label: String, values: List<String>, current: String?, change: (String?) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        FilterChip(selected = current != null, onClick = { open = true },
            label = { Text("${current ?: label} ▾") })
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            DropdownMenuItem(text = { Text(stringResource(R.string.qs_all)) }, onClick = { open = false; change(null) })
            for (value in values) {
                DropdownMenuItem(text = { Text(value) }, onClick = { open = false; change(value) })
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun XrayHub.QuickServerTools(filters: ServerFilters, count: Int) {
    val f = filters.criteria
    val running = vm.quickRunning
    val time = vm.quickFinishedAt
    var expanded by remember { mutableStateOf(false) }
    FlowRow(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp),
        itemVerticalAlignment = Alignment.CenterVertically) {
        FilledTonalButton(
            onClick = { if (running) vm.stopQuickPing() else vm.startQuickPing() },
            enabled = running || (editable && !vm.otherVpn && vm.pendingDocument == null),
            modifier = Modifier.testTag("hub_quick_ping").heightIn(min = 48.dp),
        ) {
            Text(stringResource(if (running) R.string.qs_stop else R.string.qs_ping))
        }
        if (running || vm.quickResults.isNotEmpty()) {
            Text(stringResource(R.string.qs_count, vm.quickResults.size, vm.quickTotal))
            val answered by remember(vm) { derivedStateOf { vm.quickResults.values.count { it.ms != null } } }
            Text(stringResource(R.string.qs_answered, answered), color = colors.primary)
        }
        if (time > 0) {
            Hint(DateFormat.getTimeFormat(LocalContext.current).format(Date(time)))
        }
    }
    if (running && vm.quickTotal > 0) {
        LinearProgressIndicator(progress = { vm.quickResults.size.toFloat() / vm.quickTotal.coerceAtLeast(1) },
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp))
    }
    Hint(stringResource(R.string.qs_explain))
    OutlinedTextField(value = f.query, onValueChange = { filters.criteria = f.copy(query = it) },
        modifier = Modifier.fillMaxWidth().testTag("hub_quick_search"), singleLine = true,
        label = { Text(stringResource(R.string.qs_query)) })
    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp),
        itemVerticalAlignment = Alignment.CenterVertically) {
        FilterChip(expanded, { expanded = !expanded }, label = { Text(stringResource(R.string.qs_filters)) },
            modifier = Modifier.testTag("hub_quick_filters"))
        FilterChip(f.byPing, { filters.criteria = f.copy(byPing = !f.byPing) },
            label = { Text(stringResource(R.string.qs_sort)) }, modifier = Modifier.testTag("hub_quick_sort"))
        if (expanded) {
            FilterChip(f.available, { filters.criteria = f.copy(available = !f.available) },
                label = { Text(stringResource(R.string.qs_available)) }, modifier = Modifier.testTag("hub_quick_available"))
            FilterChip(f.favorites, { filters.criteria = f.copy(favorites = !f.favorites) },
                label = { Text(stringResource(R.string.qs_favorites)) }, modifier = Modifier.testTag("hub_quick_favorites"))
            val countries = remember(filters.countries) { filters.countries.values.distinct().sorted() }
            if (countries.isNotEmpty()) Option(stringResource(R.string.qs_country), countries, f.country) {
                filters.criteria = f.copy(country = it)
            }
            val protocols = remember(vm.profiles) { vm.profiles.map { it.protocolName }.distinct().sorted() }
            Option(stringResource(R.string.qs_protocol), protocols, f.protocol) {
                filters.criteria = f.copy(protocol = it)
            }
            TextButton(onClick = {
                filters.criteria = f.copy(byPing = false)
                vm.arrange(null, !vm.byAddress)
            }, enabled = !vm.busy) {
                Text(stringResource(if (vm.byAddress) R.string.hub_order else R.string.hub_sort))
            }
        }
    }
    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(R.string.hub_profiles, count), Modifier.weight(1f), color = colors.onSurfaceVariant)
        if (f != ServerCriteria()) TextButton(onClick = { filters.criteria = ServerCriteria() }) {
            Text(stringResource(R.string.qs_reset))
        }
    }
}
