package app.velamirel.xraylab

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp

internal fun LazyListScope.finderPersonal(state: FinderState, action: (FinderAction) -> Unit) {
    item("finder_personal_query") {
        val shortcut = stringResource(R.string.fp_whitelists)
        val selected = state.query.trim().equals(shortcut, ignoreCase = true)
        Column(Modifier.fillMaxWidth()) {
            OutlinedTextField(
                value = state.query, onValueChange = { action(FinderAction.Query(it)) },
                enabled = !state.busy, singleLine = true,
                label = { Text(stringResource(R.string.fp_query)) },
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Done),
                modifier = Modifier.fillMaxWidth().testTag("finder-mine-query"),
                shape = MaterialTheme.shapes.medium,
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = selected, enabled = !state.busy,
                    onClick = { action(FinderAction.Query(if (selected) "" else shortcut)) },
                    modifier = Modifier.finderFocus(MaterialTheme.shapes.small),
                    shape = MaterialTheme.shapes.small,
                    label = { Text(shortcut) },
                )
                if (state.query.isNotEmpty()) TextButton(
                    onClick = { action(FinderAction.Query("")) }, enabled = !state.busy,
                    modifier = Modifier.finderFocus(CircleShape),
                ) { Text(stringResource(R.string.fp_clear)) }
            }
            Hint(stringResource(R.string.fp_labels))
        }
    }
    finderResults(state, action)
}

internal fun LazyListScope.finderResults(state: FinderState, action: (FinderAction) -> Unit) {
    val mine = state.tab == FinderTab.MINE
    if (state.matched.isEmpty()) {
        if (mine) item("finder_personal_empty") {
            Hint(stringResource(if (state.query.isBlank()) R.string.xd_none else R.string.fp_no_matches))
        }
        return
    }
    item("finder_personal_check") { FinderCheckPanel(state, action) }
    item("finder_personal_filters") {
        Column {
            Text(
                stringResource(R.string.fp_count, state.profiles.size),
                Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium,
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (filter in FinderFilter.entries) {
                    if (mine && filter == FinderFilter.NEW) continue
                    val label = when (filter) {
                        FinderFilter.ALL -> R.string.xa_all
                        FinderFilter.PASSED -> R.string.fp_passed
                        FinderFilter.NEW -> R.string.fp_new
                    }
                    FilterChip(
                        selected = state.filter == filter, enabled = !state.busy,
                        onClick = { action(FinderAction.Filter(filter)) },
                        modifier = Modifier.finderFocus(MaterialTheme.shapes.small),
                        shape = MaterialTheme.shapes.small,
                        label = { Text(stringResource(label)) },
                    )
                }
            }
            if (state.profiles.isEmpty()) Hint(stringResource(
                if (state.filter == FinderFilter.NEW) R.string.fp_no_new else R.string.fp_no_passed,
            ))
        }
    }
    items(state.profiles, key = { "finder_personal_${state.tab}_${it.number}" }) { hit ->
        FinderResultRow(hit, mine, state.report.results[hit.profile], state.canSelect, action)
    }
}

@Composable
private fun FinderCheckPanel(state: FinderState, action: (FinderAction) -> Unit) {
    // Filters only change the rows. The next batch and the totals use all search matches.
    val checks = state.report.results
    val checked = state.matched.count { it.profile in checks }
    val passed = state.matched.count { checks[it.profile]?.passed == true }
    val label = when {
        checked == 0 -> R.string.fp_check
        checked < state.matched.size -> R.string.fp_next
        else -> R.string.fp_repeat
    }
    HubCard {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (state.tab == FinderTab.GITHUB) Text(
                stringResource(R.string.fp_public), style = MaterialTheme.typography.bodyMedium,
            )
            Hint(stringResource(R.string.fp_scope, CATALOG_DIAGNOSTIC_LIMIT))
            Button(
                onClick = { action(FinderAction.Check) }, enabled = state.canCheck,
                shape = MaterialTheme.shapes.medium,
                modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).finderFocus(MaterialTheme.shapes.medium),
            ) { Text(stringResource(label), textAlign = TextAlign.Center) }
            if (checked > 0) Column(Modifier.semantics(mergeDescendants = true) {
                liveRegion = LiveRegionMode.Polite
            }) {
                Text(stringResource(R.string.fp_summary, passed, checked), style = MaterialTheme.typography.titleSmall)
                when (state.report.direct) {
                    FinderDirect.PASSED -> Hint(stringResource(R.string.fp_direct_passed))
                    FinderDirect.FAILED -> Hint(stringResource(R.string.fp_direct_failed))
                    FinderDirect.UNKNOWN -> Unit
                }
            }
        }
    }
}

@Composable
private fun FinderResultRow(
    hit: FinderHit, mine: Boolean, check: FinderCheck?, enabled: Boolean, action: (FinderAction) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val country = hit.country?.takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } }
    val title = stringResource(R.string.fp_profile, hit.number)
    val source = when {
        !mine -> stringResource(if (hit.known) R.string.fp_known else R.string.fp_fresh)
        hit.sources.isEmpty() -> stringResource(R.string.xr_local)
        hit.sources.size == 1 -> stringResource(R.string.fp_source, hit.sources.first() + 1)
        else -> stringResource(R.string.fp_sources, hit.sources.joinToString { (it + 1).toString() })
    }
    HubCard {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                Modifier.fillMaxWidth().semantics(mergeDescendants = true) {},
                horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically,
            ) {
                if (LocalDensity.current.fontScale <= 1.6f) HubBadge(Mark.SERVER)
                Column(Modifier.weight(1f)) {
                    Text(if (country == null) title else "$title · $country", style = MaterialTheme.typography.titleMedium)
                    Hint(source)
                    Text(hit.profile.connectionLabel(), style = MaterialTheme.typography.bodyMedium)
                }
            }
            FlowRow(
                Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                val result = when {
                    check == null -> stringResource(R.string.fp_pending)
                    check.passed -> stringResource(R.string.fp_success, check.ms)
                    else -> stringResource(R.string.fp_failed)
                }
                Text(
                    result, Modifier.align(Alignment.CenterVertically).padding(end = 8.dp),
                    style = MaterialTheme.typography.labelLarge,
                    color = if (check?.passed == true) colors.primary else colors.onSurfaceVariant,
                )
                if (mine) {
                    val description = stringResource(R.string.fp_select_description, hit.number)
                    OutlinedButton(
                        onClick = { action(FinderAction.Select(hit)) }, enabled = enabled,
                        modifier = Modifier.heightIn(min = 48.dp).finderFocus(MaterialTheme.shapes.medium)
                            .semantics { contentDescription = description },
                        shape = MaterialTheme.shapes.medium,
                    ) { Text(stringResource(R.string.fp_select)) }
                }
            }
        }
    }
}
