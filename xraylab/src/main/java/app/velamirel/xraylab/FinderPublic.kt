package app.velamirel.xraylab

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp

internal fun LazyListScope.finderPublic(state: FinderState, action: (FinderAction) -> Unit) {
    val preview = state.preview
    val repo = state.repo
    when {
        preview != null -> {
            item("public_preview") {
                ImportGroup {
                    PublicHeading(preview.link.title)
                    if (repo != null) Hint(repo.name)
                    Text(
                        stringResource(R.string.fg_compatible, preview.profiles.size, preview.newCount),
                        style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary,
                    )
                    val protocols = remember(preview) { preview.profiles.protocolSummary() }
                    if (protocols.isNotEmpty()) Hint(stringResource(R.string.xa_protocols, protocols))
                    Hint(stringResource(R.string.fg_skipped, preview.duplicateCount, preview.skipped))
                    if (preview.truncated) Hint(stringResource(R.string.fg_truncated, preview.profiles.size))
                    val capacity = preview.capacity
                    when {
                        capacity.alreadyKnown > 0 -> Hint(stringResource(R.string.fg_known))
                        capacity.full > 0 -> Hint(stringResource(R.string.fg_full))
                        else -> Hint(stringResource(R.string.fg_trust))
                    }
                    Button(
                        onClick = { action(FinderAction.Add) },
                        enabled = state.canCheck && capacity.newSources > 0,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).testTag("finder-public-add"),
                        shape = MaterialTheme.shapes.medium,
                    ) {
                        Text(stringResource(R.string.fg_add), textAlign = TextAlign.Center)
                    }
                }
            }
            finderResults(state, action)
        }
        repo != null -> {
            item("public_source") {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    PublicHeading(repo.name)
                    if (state.links.isNotEmpty()) Hint(stringResource(R.string.fg_pick_file))
                }
            }
            itemsIndexed(state.links, key = { index, _ -> "public_file_$index" }) { _, link ->
                PublicChoice(
                    title = link.title, label = stringResource(R.string.fg_preview), enabled = state.canCheck,
                    onClick = { action(FinderAction.Preview(link)) },
                )
            }
        }
        else -> {
            item("public_query") { PublicQuery(state, action) }
            item("public_order") { PublicOrder(state, action) }
            if (state.repos.isNotEmpty()) {
                item("public_results") {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        PublicHeading(stringResource(R.string.fg_found, state.repos.size))
                        Hint(stringResource(R.string.fg_disclaimer))
                    }
                }
            } else if (state.searched && !state.busy && state.error == FinderError.NONE) {
                item("public_empty") { Hint(stringResource(R.string.fg_empty)) }
            }
            itemsIndexed(state.repos, key = { index, _ -> "public_repo_$index" }) { _, result ->
                PublicChoice(
                    title = result.name, label = stringResource(R.string.fg_open), enabled = state.canCheck,
                    onClick = { action(FinderAction.Open(result)) },
                ) {
                    Hint(stringResource(R.string.fg_metadata, result.updated, result.stars))
                    if (result.marked) Text(
                        stringResource(R.string.fg_marked), color = MaterialTheme.colorScheme.primary,
                        style = MaterialTheme.typography.labelLarge,
                    )
                }
            }
        }
    }
}

@Composable
private fun PublicHeading(title: String) {
    Text(title, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium)
}

@Composable
private fun PublicQuery(state: FinderState, action: (FinderAction) -> Unit) {
    val focus = LocalFocusManager.current
    val search = {
        focus.clearFocus()
        if (state.canCheck) action(FinderAction.Search)
    }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        val label = stringResource(R.string.fg_query)
        PublicHeading(label)
        OutlinedTextField(
            value = state.publicQuery, onValueChange = { action(FinderAction.Query(it)) },
            enabled = !state.busy, singleLine = true,
            placeholder = { Text(stringResource(R.string.fg_allowlists)) },
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search, autoCorrectEnabled = false),
            keyboardActions = KeyboardActions(onSearch = { search() }),
            shape = MaterialTheme.shapes.medium,
            modifier = Modifier.fillMaxWidth().semantics { contentDescription = label }.testTag("finder-public-query"),
        )
        Hint(stringResource(R.string.fg_privacy))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (query in listOf("", "VLESS", "Xray")) {
                FilterChip(
                    selected = state.publicQuery.equals(query, ignoreCase = true), enabled = !state.busy,
                    onClick = { action(FinderAction.Query(query)) },
                    label = { Text(if (query.isEmpty()) stringResource(R.string.fg_allowlists) else query) },
                )
            }
        }
        Button(
            onClick = search, enabled = state.canCheck, shape = MaterialTheme.shapes.medium,
            modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).testTag("finder-public-search"),
        ) {
            Text(stringResource(R.string.fg_search), textAlign = TextAlign.Center)
        }
    }
}

@Composable
private fun PublicOrder(state: FinderState, action: (FinderAction) -> Unit) {
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        for (sort in FinderOrder.entries) {
            val label = when (sort) {
                FinderOrder.RELEVANCE -> R.string.fg_relevance
                FinderOrder.RECENT -> R.string.fg_recent
                FinderOrder.STARS -> R.string.fg_stars
            }
            FilterChip(
                selected = state.order == sort, enabled = !state.busy,
                onClick = { if (state.order != sort) action(FinderAction.Order(sort)) },
                label = { Text(stringResource(label)) },
            )
        }
    }
}

@Composable
private fun PublicChoice(
    title: String, label: String, enabled: Boolean, onClick: () -> Unit,
    details: @Composable ColumnScope.() -> Unit = {},
) {
    val colors = MaterialTheme.colorScheme
    var focused by remember { mutableStateOf(false) }
    Surface(
        modifier = Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.medium, color = colors.surface,
        border = if (focused) BorderStroke(2.dp, colors.primary) else BorderStroke(1.dp, colors.outlineVariant),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().onFocusChanged { focused = it.isFocused }
                .clickable(enabled = enabled, role = Role.Button, onClickLabel = label, onClick = onClick)
                .heightIn(min = 56.dp).padding(14.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically,
        ) {
            if (LocalDensity.current.fontScale <= 1.6f) HubBadge(Mark.STACK)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(title, style = MaterialTheme.typography.titleSmall)
                details()
                Text(label, style = MaterialTheme.typography.labelLarge,
                    color = if (enabled) colors.primary else colors.onSurfaceVariant)
            }
        }
    }
}
