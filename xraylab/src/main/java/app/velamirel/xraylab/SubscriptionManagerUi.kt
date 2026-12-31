@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.velamirel.xraylab

import android.text.format.Formatter
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.ui.graphics.luminance
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

internal val SourceRow.usesSavedCatalog: Boolean get() = host != null && enabled && count > 0 &&
    failure != null && failure != SubscriptionFailure.GONE && failure != SubscriptionFailure.EXPIRED

// Background backoff does not prevent a manual update. Server deadlines do.
internal fun List<SourceRow>.firstManualRefresh(): Long? =
    filter { it.enabled && it.host != null }.minOfOrNull { it.serverRetryAfter }

@Composable
internal fun waitingForServer(until: Long): Boolean {
    if (until <= System.currentTimeMillis()) return false
    val waiting by produceState(true, until) {
        while (true) {
            val remaining = until - System.currentTimeMillis()
            if (remaining <= 0L) break
            // Re-evaluate the wall clock on long waits, including after device sleep.
            delay(remaining.coerceAtMost(60_000L))
        }
        value = false
    }
    return waiting
}

@Composable
internal fun SourceRetry(row: SourceRow, waiting: Boolean) {
    if (!row.enabled || row.host == null) return
    if (waiting) {
        Hint(stringResource(R.string.xr_server_retry, shortDate(row.serverRetryAfter)))
    } else if (row.failure != SubscriptionFailure.NETWORK && row.retryAfter > System.currentTimeMillis()) {
        Hint(stringResource(R.string.xr_retry_at, shortDate(row.retryAfter)))
    }
}

@Composable
internal fun sourceTitle(index: Int, row: SourceRow): String {
    val host = row.host ?: stringResource(R.string.xr_local)
    // Keep the actual host visible and isolate the direction of the provider-supplied label.
    val name = row.title?.let { "$host · \u2068$it\u2069" } ?: host
    return stringResource(R.string.xr_source, index + 1, name)
}

internal val SubscriptionFailure.failureMessageRes: Int get() = when (this) {
    SubscriptionFailure.EXPIRED -> R.string.xa_expired
    SubscriptionFailure.GONE -> R.string.xa_gone
    SubscriptionFailure.AUTH -> R.string.xa_auth
    SubscriptionFailure.MISSING -> R.string.xa_missing
    SubscriptionFailure.RATE_LIMIT -> R.string.xa_rate
    SubscriptionFailure.REDIRECT -> R.string.xa_redirect
    SubscriptionFailure.INVALID -> R.string.xa_invalid
    SubscriptionFailure.SERVER -> R.string.xa_server_error
    SubscriptionFailure.NETWORK -> R.string.xa_network_error
}

@Composable
private fun FeedFailure(failure: SubscriptionFailure) {
    Text(stringResource(failure.failureMessageRes), style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.error)
}

@Composable
internal fun SubscriptionHeader(
    vm: XrayViewModel, editable: Boolean, managing: Boolean,
    toggle: () -> Unit, add: () -> Unit, openDocument: () -> Unit, clear: () -> Unit,
) {
    val sources = vm.sources
    val filtered = sources.indexOfFirst { it.id == vm.filterId }
    val firstRefresh = sources.firstManualRefresh()
    var menuOpen by remember(managing) { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f).padding(end = 8.dp)) {
                if (vm.loaded && !vm.unreadable) CatalogCapacity(sources.size, vm.uniqueCount)
            }
            Box {
                TextButton(onClick = { menuOpen = true }) { Text(stringResource(R.string.tide_subs_more)) }
                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                    Column(Modifier.widthIn(max = 268.dp).padding(horizontal = 16.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Hint(stringResource(R.string.xr_unique, vm.uniqueCount, vm.duplicates))
                        if (managing && firstRefresh != null) {
                            val custom = sources.any { it.host != null && it.enabled && it.intervalHours > 0 }
                            Hint(stringResource(if (custom) R.string.xa_auto_update else R.string.xr_auto))
                        }
                    }
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.xr_txt)) }, enabled = editable,
                        onClick = {
                            menuOpen = false
                            openDocument()
                        },
                    )
                    if (managing) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.xr_hide_sources)) },
                            onClick = {
                                menuOpen = false
                                toggle()
                            },
                        )
                        HorizontalDivider()
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.xr_clear_all)) }, enabled = editable,
                            colors = MenuDefaults.itemColors(textColor = colors.error),
                            onClick = {
                                menuOpen = false
                                clear()
                            },
                        )
                    }
                }
            }
        }
        BoxWithConstraints(Modifier.fillMaxWidth()) {
            val addButton: @Composable (Modifier) -> Unit = { modifier ->
                Button(
                    onClick = add, enabled = editable, modifier = modifier.heightIn(min = 50.dp),
                    shape = RoundedCornerShape(16.dp), contentPadding = PaddingValues(12.dp),
                ) {
                    Text(stringResource(R.string.hub_add), style = MaterialTheme.typography.titleMedium,
                        textAlign = TextAlign.Center)
                }
            }
            val secondary: @Composable (Modifier) -> Unit = { modifier ->
                if (!managing) {
                    TextButton(onClick = toggle, modifier = modifier) {
                        Text(stringResource(R.string.tide_subs_show), textAlign = TextAlign.Center)
                    }
                } else if (firstRefresh != null) {
                    TextButton(onClick = vm::refresh, modifier = modifier,
                        enabled = editable && !waitingForServer(firstRefresh)) {
                        Text(stringResource(R.string.hub_refresh), textAlign = TextAlign.Center)
                    }
                }
            }
            if (maxWidth < 326.dp * LocalDensity.current.fontScale) {
                Column {
                    addButton(Modifier.fillMaxWidth())
                    secondary(Modifier.fillMaxWidth())
                }
            } else {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    addButton(Modifier.weight(1f))
                    secondary(Modifier)
                }
            }
        }
        if (!managing && vm.uniqueCount == 0) {
            if (sources.none { it.enabled }) Hint(stringResource(R.string.xa_enable_first))
            sources.filter { it.enabled }.mapNotNull { it.failure }.distinct().forEach { FeedFailure(it) }
        }
        if (filtered >= 0) {
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(
                    sourceTitle(filtered, sources[filtered]), Modifier.padding(vertical = 12.dp, horizontal = 4.dp),
                    color = colors.primary, style = MaterialTheme.typography.bodyMedium,
                )
                TextButton(onClick = { vm.filter(null) }, enabled = editable) {
                    Text(stringResource(R.string.xr_all_profiles))
                }
            }
        }
    }
}

@Composable
internal fun SubscriptionRow(
    index: Int, row: SourceRow, editable: Boolean, selected: Boolean,
    show: () -> Unit, setEnabled: (Boolean) -> Unit, refresh: () -> Unit, remove: () -> Unit,
) {
    var details by rememberSaveable(row.id) { mutableStateOf(false) }
    val waiting = row.enabled && waitingForServer(row.serverRetryAfter)
    val edge = if (colors.surface.luminance() < .5f) BorderStroke(1.dp, colors.outlineVariant) else null
    Surface(Modifier.fillMaxWidth(), shape = RoundedCornerShape(20.dp), color = colors.surface, border = edge) {
        Column(Modifier.padding(horizontal = 16.dp).padding(top = 12.dp, bottom = 8.dp)) {
            Row(
                Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                HubBadge(Mark.STACK)
                val host = row.host ?: stringResource(R.string.xr_local)
                val numberedHost = stringResource(R.string.xr_source, index + 1, host)
                Column(Modifier.weight(1f)) {
                    Text(
                        row.title?.let { "\u2068$it\u2069" } ?: numberedHost,
                        modifier = Modifier.semantics { heading(); this.selected = selected },
                        style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
                        color = if (selected) colors.primary else colors.onSurface,
                    )
                    if (row.title != null) Hint(numberedHost)
                }
                if (row.host != null) {
                    val label = stringResource(R.string.xa_enabled) + " · " + sourceTitle(index, row)
                    Switch(
                        checked = row.enabled, onCheckedChange = setEnabled, enabled = editable,
                        modifier = Modifier.semantics { contentDescription = label }, colors = hubSwitchColors(),
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            StoredProfileCapacity(row)
            if (row.enabled) {
                row.failure?.let { FeedFailure(it) }
                if (row.usesSavedCatalog) Hint(stringResource(R.string.xr_saved_catalog))
                SourceRetry(row, waiting)
            } else {
                Hint(stringResource(R.string.xa_disabled))
            }
            Quota(row)
            HorizontalDivider(Modifier.padding(top = 12.dp, bottom = 4.dp), color = colors.outlineVariant)
            FlowRow(
                Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (row.enabled) {
                    FilledTonalButton(
                        onClick = show, enabled = editable && row.count > 0,
                        shape = RoundedCornerShape(12.dp), contentPadding = PaddingValues(12.dp, 8.dp),
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = colors.primary.copy(alpha = .1f), contentColor = colors.primary,
                        ),
                    ) { Text(stringResource(R.string.tide_subs_servers), textAlign = TextAlign.Center) }
                    if (row.host != null) TextButton(onClick = refresh, enabled = editable && !waiting) {
                        Text(stringResource(R.string.xr_refresh))
                    }
                }
                TextButton(onClick = { details = !details }) {
                    Text(stringResource(if (details) R.string.tide_subs_less else R.string.hub_details))
                }
            }
            if (details) {
                Column(Modifier.padding(top = 6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    SourceDetails(row)
                    TextButton(onClick = remove, enabled = editable, colors = deleteColors()) {
                        Text(stringResource(R.string.xr_clear))
                    }
                }
            }
        }
    }
}

@Composable
private fun SourceDetails(row: SourceRow) {
    if (row.updated > 0) {
        val label = if (row.host != null) R.string.xr_last_subscription_update else R.string.xr_updated
        Hint(stringResource(label, shortDate(row.updated)))
    }
    if (row.expiresAt > 0) Hint(stringResource(R.string.xa_expiration, shortDate(row.expiresAt)))
    val used = row.usedBytes
    val limit = row.limitBytes
    if (used != null && limit != null) {
        val remaining = Formatter.formatShortFileSize(LocalContext.current, (limit - used).coerceAtLeast(0L))
        Hint(stringResource(R.string.xa_remaining, remaining))
    }
    if (row.host != null && row.intervalHours > 0) Hint(stringResource(R.string.xa_interval, row.intervalHours))
    if (row.host != null && row.attempts > 0) Hint(stringResource(R.string.xr_attempts, row.attempts))
}

@Composable
private fun deleteColors() = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)

@Composable
internal fun RemoveSourceDialog(
    index: Int, row: SourceRow, editable: Boolean, dismiss: () -> Unit, remove: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(stringResource(R.string.xr_remove_source)) },
        text = {
            Column {
                Text(sourceTitle(index, row), style = MaterialTheme.typography.titleSmall)
                Text(stringResource(R.string.xr_remove_info))
            }
        },
        confirmButton = {
            TextButton(onClick = remove, enabled = editable, colors = deleteColors()) {
                Text(stringResource(R.string.xr_clear))
            }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(R.string.xr_cancel)) } },
    )
}

internal val ManagerNotice.refreshTotal: Int? get() = refreshed?.plus(failed)

@Composable
internal fun ManagerResult(notice: ManagerNotice) {
    Column(Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite }) {
        val total = notice.refreshTotal
        if (total != null) {
            val status = if (total == 0) stringResource(R.string.xr_refresh_empty)
                else stringResource(R.string.xr_refresh_sources, total - notice.failed, total)
            Text(status, style = MaterialTheme.typography.titleSmall)
        }
        if (total == null || notice.added > 0 || notice.duplicates > 0) {
            Text(
                stringResource(R.string.xr_manager_result, notice.added, notice.duplicates),
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        if (notice.failed > 0) {
            Text(
                stringResource(R.string.xr_failed_sources, notice.failed),
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error,
            )
        }
        if (total == null || total == 1) notice.failure?.let { FeedFailure(it) }
        if (notice.recoveryQueued) Hint(stringResource(R.string.xr_recovery_queued))
        if (notice.cappedSources > 0) {
            Hint(stringResource(R.string.xr_capped_sources, notice.cappedSources, Vless.MAX_PROFILES))
        }
        if (notice.skipped > 0) Hint(stringResource(R.string.xr_manager_skipped, notice.skipped))
        for ((reason, count) in notice.reasons.entries.sortedByDescending { it.value }) {
            if (reason == ImportReason.DUPLICATE || count <= 0) continue
            val label = stringResource(reason.labelRes(json = null))
            Hint(stringResource(R.string.xr_import_reason_count, label, count))
        }
        if (notice.happ > 0) Hint(stringResource(R.string.xr_txt_happ, notice.happ))
    }
}

