@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.velamirel.xraylab

import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.core.graphics.drawable.toBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun HybridPanel(vm: XrayViewModel, editable: Boolean) {
    val rules = vm.routing
    var editing by rememberSaveable(rules, editable) { mutableStateOf(false) }
    var failed by remember(rules) { mutableStateOf(false) }
    val open = { failed = false; editing = true }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FilterChip(selected = !rules.enabled, enabled = editable, onClick = {
            if (rules.enabled) failed = !vm.saveRouting(rules.copy(enabled = false))
        }, label = { Text(stringResource(R.string.xh_only)) })
        FilterChip(selected = rules.enabled, enabled = editable, onClick = open,
            label = { Text(stringResource(R.string.xd_hybrid)) })
        if (rules.enabled) {
            TextButton(onClick = open, enabled = editable) {
                Text(stringResource(R.string.xh_routes, rules.apps.size + rules.sites.size + rules.forceXray.size))
            }
        }
    }
    if (failed) RouteMessage(R.string.xh_save_error)
    if (editing && editable) {
        RouteEditor(rules, dismiss = { editing = false }, save = vm::saveRouting)
    }
}

// Two full-length domain lists fit comfortably in saved state even with wildcard prefixes.
private const val MAX_SITE_TEXT = 512 * HYBRID_RULE_LIMIT

private class SiteDraft(val text: String, rejected: Boolean, val change: (String) -> Unit) {
    val names = linkedSetOf<String>()
    val error = validate(rejected)

    private fun validate(rejected: Boolean): Int {
        if (rejected) return R.string.xh_paste_limit
        for (line in text.lineSequence()) {
            if (line.isBlank()) continue
            names += normalizeHybridSite(line) ?: return R.string.xh_invalid
            if (names.size > HYBRID_RULE_LIMIT) return R.string.xh_limit
        }
        return 0
    }
}

@Composable
private fun rememberSiteDraft(initial: Set<String>): SiteDraft {
    var text by rememberSaveable { mutableStateOf(initial.joinToString("\n")) }
    var rejected by rememberSaveable { mutableStateOf(false) }
    return remember(text, rejected) {
        SiteDraft(text, rejected) {
            rejected = it.length > MAX_SITE_TEXT
            if (!rejected) text = it
        }
    }
}

@Composable
internal fun RouteEditor(initial: HybridRules, dismiss: () -> Unit, save: (HybridRules) -> Boolean) {
    val supportsApps = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
    var showApps by rememberSaveable { mutableStateOf(false) }
    var selected by rememberSaveable { mutableStateOf(ArrayList(if (supportsApps) initial.apps else emptySet())) }
    var search by rememberSaveable { mutableStateOf("") }
    val dpi = rememberSiteDraft(initial.sites)
    val xray = rememberSiteDraft(initial.forceXray)
    var failed by remember(selected, dpi, xray) { mutableStateOf(false) }
    val conflict = maskedDpiSite(dpi.names, xray.names)
    val clearing = clearHybridSelection(initial, selected.isEmpty(), dpi.text, xray.text)
    val validation = when {
        dpi.error != 0 -> dpi.error
        xray.error != 0 -> xray.error
        conflict -> R.string.xh_conflict
        selected.size > HYBRID_RULE_LIMIT -> R.string.xh_limit
        !clearing && selected.isEmpty() && dpi.names.isEmpty() -> if (supportsApps) R.string.xh_empty else R.string.xh_empty_sites
        else -> 0
    }
    val context = LocalContext.current.applicationContext
    var catalog by remember { mutableStateOf<Result<List<LauncherApp>>?>(null) }
    LaunchedEffect(showApps) {
        if (supportsApps && showApps && catalog == null) {
            catalog = withContext(Dispatchers.IO) { runCatching { launcherApps(context, initial.apps) } }
        }
    }
    val matches = remember(catalog, search) {
        val query = search.trim()
        catalog?.getOrNull()?.filter {
            it.id.contains(query, ignoreCase = true) || it.label?.contains(query, ignoreCase = true) == true
        }
    }

    Dialog(onDismissRequest = dismiss, properties = DialogProperties(
        securePolicy = SecureFlagPolicy.SecureOn, usePlatformDefaultWidth = false, decorFitsSystemWindows = false,
    )) {
        Surface(
            Modifier.safeDrawingPadding().padding(12.dp).widthIn(max = 560.dp).fillMaxWidth().heightIn(max = 660.dp),
            shape = MaterialTheme.shapes.extraLarge,
        ) {
            Column(Modifier.padding(horizontal = 18.dp, vertical = 12.dp)) {
                LazyColumn(Modifier.weight(1f, fill = false), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    item {
                        Text(stringResource(R.string.xh_title), style = MaterialTheme.typography.titleLarge)
                        Hint(stringResource(R.string.xd_hybrid_scope))
                        FlowRow(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(selected = !showApps, onClick = { showApps = false },
                                label = { Text(stringResource(R.string.xh_sites, dpi.names.size + xray.names.size)) })
                            FilterChip(selected = showApps, enabled = supportsApps, onClick = { showApps = true },
                                label = { Text(stringResource(R.string.xh_apps, selected.size)) })
                        }
                        if (!supportsApps) Hint(stringResource(R.string.xh_apps_version))
                    }
                    if (showApps) {
                        item {
                            OutlinedTextField(
                                value = search, onValueChange = { search = it.take(255) }, singleLine = true,
                                modifier = Modifier.fillMaxWidth(), label = { Text(stringResource(R.string.xh_search)) },
                            )
                            if (selected.size == HYBRID_RULE_LIMIT) {
                                Hint(stringResource(R.string.xh_limit, HYBRID_RULE_LIMIT))
                            }
                        }
                        when {
                            catalog == null -> item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
                            matches == null -> item { RouteMessage(R.string.xh_load_error) }
                            matches.isEmpty() -> item { Hint(stringResource(R.string.xh_no_results)) }
                            else -> items(matches, key = { it.id }) { app ->
                                val checked = app.id in selected
                                LauncherRow(app, checked, checked || (app.label != null && selected.size < HYBRID_RULE_LIMIT)) {
                                    selected = ArrayList(if (it) selected + app.id else selected - app.id)
                                }
                            }
                        }
                    } else {
                        item { Hint(stringResource(R.string.xh_sites_hint)) }
                        item { SiteField(R.string.xh_dpi_sites, dpi, conflict) }
                        item { SiteField(R.string.xh_xray_sites, xray, conflict) }
                        item { Hint(stringResource(R.string.xh_priority)) }
                    }
                }
                if (validation != 0) RouteMessage(validation)
                if (failed) RouteMessage(R.string.xh_save_error)
                FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
                    TextButton(onClick = dismiss) { Text(stringResource(R.string.xr_cancel)) }
                    Button(enabled = validation == 0, onClick = {
                        val rules = if (clearing) HybridRules()
                            else HybridRules(enabled = true, apps = selected.toSet(), sites = dpi.names, forceXray = xray.names)
                        if (save(rules)) dismiss() else failed = true
                    }) { Text(stringResource(if (clearing) R.string.xh_reset else R.string.xh_apply)) }
                }
            }
        }
    }
}

internal fun clearHybridSelection(initial: HybridRules, noApps: Boolean, sites: String, forceXray: String): Boolean =
    noApps && sites.isBlank() && forceXray.isBlank() &&
        (initial.apps.isNotEmpty() || initial.sites.isNotEmpty() || initial.forceXray.isNotEmpty())

@Composable
private fun SiteField(label: Int, draft: SiteDraft, conflict: Boolean) {
    OutlinedTextField(
        value = draft.text, onValueChange = draft.change, label = { Text(stringResource(label)) },
        modifier = Modifier.fillMaxWidth(), isError = draft.error != 0 || conflict, minLines = 2, maxLines = 4,
        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
    )
}

@Composable
private fun RouteMessage(message: Int) {
    val prompt = message == R.string.xh_empty || message == R.string.xh_empty_sites
    Text(
        if (message == R.string.xh_limit) stringResource(message, HYBRID_RULE_LIMIT) else stringResource(message),
        Modifier.padding(vertical = 6.dp).semantics { liveRegion = LiveRegionMode.Polite },
        style = MaterialTheme.typography.bodySmall,
        color = if (prompt) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error,
    )
}

private data class LauncherApp(val id: String, val label: String?)

@Suppress("DEPRECATION")
private fun launcherApps(context: Context, selected: Set<String>): List<LauncherApp> {
    val pm = context.packageManager
    val apps = mutableMapOf<String, LauncherApp>()
    for (category in listOf(Intent.CATEGORY_LAUNCHER, Intent.CATEGORY_LEANBACK_LAUNCHER)) {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(category)
        for (result in pm.queryIntentActivities(intent, 0)) {
            val info = result.activityInfo?.applicationInfo ?: continue
            val id = info.packageName
            if (info.uid == context.applicationInfo.uid || id in apps) continue
            val label = runCatching { info.loadLabel(pm).toString().trim() }.getOrDefault("")
            apps[id] = LauncherApp(id, label.ifBlank { id })
        }
    }
    // Keep saved entries removable even after an uninstall or a change in package visibility.
    for (id in selected - apps.keys) apps[id] = LauncherApp(id, null)
    return apps.values.sortedWith(compareBy({ it.id !in selected }, { (it.label ?: it.id).lowercase() }))
}

@Composable
private fun LauncherRow(app: LauncherApp, checked: Boolean, enabled: Boolean, toggle: (Boolean) -> Unit) {
    val pm = LocalContext.current.packageManager
    val size = with(LocalDensity.current) { 32.dp.roundToPx() }
    val icon by produceState<ImageBitmap?>(null, app.id, size) {
        if (app.label != null) value = withContext(Dispatchers.IO) {
            runCatching { pm.getApplicationIcon(app.id).toBitmap(size, size).asImageBitmap() }.getOrNull()
        }
    }
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp)
            .toggleable(checked, enabled = enabled, role = Role.Checkbox, onValueChange = toggle),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(Modifier.size(32.dp)) { icon?.let { Image(it, contentDescription = null, modifier = Modifier.fillMaxSize()) } }
        Column(Modifier.weight(1f)) {
            Text(app.label ?: stringResource(R.string.xh_unavailable), style = MaterialTheme.typography.bodyMedium)
            Hint(app.id)
        }
        Checkbox(checked, onCheckedChange = null, enabled = enabled)
    }
}
