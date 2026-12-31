package app.velamirel.xraylab

import android.text.format.DateUtils
import android.text.format.Formatter
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.text.DateFormat
import java.util.Date

internal fun SourceRow.usageFraction(): Float? {
    val used = usedBytes?.takeIf { it >= 0L } ?: return null
    val limit = limitBytes?.takeIf { it > 0L } ?: return null
    return (used.toDouble() / limit).coerceIn(0.0, 1.0).toFloat()
}

internal fun SourceRow.daysLeft(now: Long): Long? =
    if (expiresAt <= now || failure == SubscriptionFailure.GONE || failure == SubscriptionFailure.EXPIRED) null
    else 1 + (expiresAt - now - 1) / DateUtils.DAY_IN_MILLIS

internal val SourceRow.hubStateLabel: Int? get() = when {
    !enabled -> R.string.hub_disabled
    usesSavedCatalog -> R.string.xr_saved_catalog
    host == null || failure != null || count == 0 -> null
    else -> R.string.hub_enabled
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun Quota(row: SourceRow) {
    val context = LocalContext.current
    @Composable fun size(bytes: Long): String = if (bytes in 1_000_000_000L until 1_000_000_000_000L &&
        bytes % 1_000_000_000L != 0L) stringResource(R.string.hub_gb, bytes / 1e9)
        else Formatter.formatShortFileSize(context, bytes)
    val used = row.usedBytes?.let { size(it) }
    val limit = row.limitBytes?.takeIf { it > 0 }?.let { size(it) }
    val days = row.daysLeft(System.currentTimeMillis())
    val usage = when {
        used != null && limit != null -> stringResource(R.string.hub_usage, used, limit)
        used != null -> stringResource(R.string.xa_usage, used)
        limit != null -> stringResource(R.string.xa_limit, limit)
        else -> null
    }
    if (usage == null && days == null) return
    FlowRow(
        Modifier.fillMaxWidth().padding(top = 12.dp),
        horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        if (usage != null) Text(usage, Modifier.padding(end = 8.dp), style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold)
        if (days != null) Text(pluralStringResource(R.plurals.hub_days, days.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), days),
            style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
    }
    row.usageFraction()?.let { fraction ->
        LinearProgressIndicator(progress = { fraction }, modifier = Modifier.fillMaxWidth().padding(top = 10.dp),
            color = colors.primary, trackColor = colors.outlineVariant, gapSize = 0.dp, drawStopIndicator = {})
    }
}

@Composable
private fun XrayHub.Feed(index: Int, row: SourceRow, showServers: () -> Unit, remove: () -> Unit) {
    var details by rememberSaveable { mutableStateOf(false) }
    val name = sourceTitle(index, row)
    HubCard {
        Row(Modifier.fillMaxWidth().heightIn(min = 70.dp).padding(horizontal = 14.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Row(Modifier.weight(1f).hubFocus().clickable { details = !details }.heightIn(min = 56.dp),
                verticalAlignment = Alignment.CenterVertically) {
                if (LocalDensity.current.fontScale <= 1.6f) HubBadge(Mark.STACK)
                Column(Modifier.weight(1f).padding(horizontal = 11.dp, vertical = 7.dp)) {
                    Text(row.title?.let { "\u2068$it\u2069" } ?: name, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, lineHeight = 20.sp)
                    if (row.title != null && row.host != null) Hint(stringResource(R.string.xr_source, index + 1, row.host))
                    StoredProfileCapacity(row)
                    row.hubStateLabel?.let { Hint(stringResource(it)) }
                }
            }
            if (row.host != null) Switch(row.enabled, { vm.setSourceEnabled(row.id, it) },
                Modifier.hubFocus().semantics { contentDescription = name }, enabled = editable,
                colors = hubSwitchColors())
        }
        HorizontalDivider(Modifier.padding(horizontal = 14.dp), color = colors.outlineVariant)
        Column(Modifier.padding(horizontal = 14.dp)) {
            Quota(row)
            if (row.enabled) row.failure?.let { Warning(it.failureMessageRes) }
            val waiting = row.enabled && waitingForServer(row.serverRetryAfter)
            SourceRetry(row, waiting)
            BoxWithConstraints(Modifier.fillMaxWidth()) {
                val time = if (row.updated <= 0) "" else if (DateUtils.isToday(row.updated))
                    stringResource(R.string.hub_today, DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(row.updated)))
                    else shortDate(row.updated)
                val lastUpdate = if (row.host != null && time.isNotEmpty())
                    stringResource(R.string.xr_last_subscription_update, time) else time
                val stacked = maxWidth < 260.dp * LocalDensity.current.fontScale
                Column {
                    if (stacked && lastUpdate.isNotEmpty()) Hint(lastUpdate)
                    Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.End) {
                        if (!stacked) Text(lastUpdate, Modifier.weight(1f), color = colors.onSurfaceVariant,
                            fontSize = 13.sp, lineHeight = 17.sp)
                        if (row.host != null && row.enabled) TextButton({ vm.refreshOne(row.id) },
                            modifier = (if (stacked) Modifier.weight(1f, fill = false) else Modifier).hubFocus(),
                            enabled = editable && !waiting) {
                            Text(stringResource(R.string.xr_refresh))
                        }
                        IconButton({ details = !details }, Modifier.hubFocus()) {
                            val desc = stringResource(if (details) R.string.xr_cancel else R.string.hub_details)
                            Text(if (details) "−" else "•••", Modifier.semantics { contentDescription = desc })
                        }
                    }
                }
            }
            if (details) {
                if (row.expiresAt > 0) Hint(stringResource(R.string.xa_expiration, shortDate(row.expiresAt)))
                if (row.intervalHours > 0) Hint(stringResource(R.string.xa_interval, row.intervalHours))
                if (row.attempts > 0) Hint(stringResource(R.string.xr_attempts, row.attempts))
                if (!row.enabled) Hint(stringResource(R.string.xa_disabled))
                if (row.count > 0) TextButton(showServers, Modifier.testTag("hub_source_servers_$index").hubFocus()) {
                    Text(stringResource(R.string.tide_subs_servers))
                }
                TextButton(remove, Modifier.hubFocus(), enabled = editable) { Text(stringResource(R.string.xr_clear), color = colors.error) }
            }
        }
    }
}

@Composable
fun XrayHub.Subscriptions(back: () -> Unit, servers: () -> Unit, add: () -> Unit, manage: () -> Unit,
                          diagnostics: () -> Unit, description: String) {
    var removing by remember { mutableStateOf<String?>(null) }
    var confirmClear by remember(vm.finderCatalog, editable) { mutableStateOf(false) }
    val rows = vm.sources
    var finding by remember { mutableStateOf(false) }
    if (finding) SubscriptionFinder(vm, dismiss = { finding = false }) { profile ->
        vm.filter(null)
        vm.chooseHomeServer(profile)
        servers()
    }
    val tools: @Composable () -> Unit = {
        BoxWithConstraints(Modifier.fillMaxWidth()) {
            val refresh: @Composable () -> Unit = {
                rows.firstManualRefresh()?.let { firstRefresh ->
                    TextButton(vm::refresh, Modifier.hubFocus(), enabled = editable && !waitingForServer(firstRefresh)) {
                        Text(stringResource(R.string.hub_refresh))
                    }
                }
            }
            val capacity: @Composable () -> Unit = {
                if (vm.loaded && !vm.unreadable) CatalogCapacity(rows.size, vm.uniqueCount)
            }
            if (maxWidth < 310.dp * LocalDensity.current.fontScale) {
                Column(Modifier.fillMaxWidth()) { capacity(); refresh() }
            } else {
                Row(Modifier.fillMaxWidth().heightIn(min = 48.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) { capacity() }
                    refresh()
                }
            }
        }
        if (vm.loaded && !vm.unreadable) {
            FinderEntry(!vm.busy && !vm.awaitingConsent) { finding = true }
        }
    }
    val addButton: @Composable () -> Unit = {
        Button(if (vm.unreadable) manage else add, Modifier.fillMaxWidth().heightIn(min = 48.dp).hubFocus(),
            shape = RoundedCornerShape(16.dp), enabled = editable || vm.unreadable) {
            Text(stringResource(if (vm.unreadable) R.string.hub_more else R.string.hub_add))
        }
        Spacer(Modifier.height(10.dp))
    }
    HubAdaptiveLayout(controls = { wide ->
        HubHeader(stringResource(R.string.xd_xray), back, diagnostics, description)
        CatalogTabs(showServers = false, switch = servers)
        if (wide) {
            tools()
            addButton()
        }
    }) { wide ->
        LazyColumn(Modifier.weight(1f).testTag("hub_subscription_list"), verticalArrangement = Arrangement.spacedBy(12.dp),
            contentPadding = PaddingValues(bottom = 18.dp)) {
            item {
                if (!wide) tools()
                Notice()
                vm.notice?.let { ManagerResult(it) }
                if (rows.isEmpty() && vm.loaded && !vm.unreadable) Hint(stringResource(R.string.xd_empty))
            }
            itemsIndexed(rows, key = { _, row -> row.id }) { index, row ->
                Feed(index, row, showServers = {
                    sourceFilter.value = row.id
                    servers()
                }, remove = { removing = row.id })
            }
            item {
                if (!wide) addButton()
                if (rows.any { it.host != null }) Hint(stringResource(R.string.hub_schedule))
                if (rows.isNotEmpty() && !vm.unreadable) {
                    TextButton({ confirmClear = true }, Modifier.testTag("hub_clear_catalog").hubFocus(), enabled = editable) {
                        Text(stringResource(R.string.xr_clear_all), color = colors.error)
                    }
                }
            }
        }
    }
    if (confirmClear) AlertDialog(
        title = { Text(stringResource(R.string.xr_clear_confirm)) },
        text = { Text(stringResource(R.string.xr_clear_info)) },
        onDismissRequest = { confirmClear = false },
        confirmButton = {
            TextButton(enabled = editable, onClick = {
                confirmClear = false
                vm.clear()
            }) { Text(stringResource(R.string.xr_clear_all), color = colors.error) }
        },
        dismissButton = {
            TextButton(onClick = { confirmClear = false }) { Text(stringResource(R.string.xr_cancel)) }
        },
    )
    val index = rows.indexOfFirst { it.id == removing }
    if (index >= 0) {
        val row = rows[index]
        RemoveSourceDialog(index, row, editable, dismiss = { removing = null }, remove = {
            removing = null
            vm.remove(row.id)
        })
    }
}
