package app.velamirel.xraylab

import androidx.compose.foundation.layout.*
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp

@Composable
internal fun ManualServerPager(
    window: ManualServerPage<Profile>,
    selectedIndex: Int,
    changePage: (Int) -> Unit,
    showSelected: () -> Unit,
    modifier: Modifier = Modifier,
) {
    if (window.pageCount <= 1) return
    val previous = remember { FocusRequester() }
    val next = remember { FocusRequester() }
    var previousFocused by remember { mutableStateOf(false) }
    var nextFocused by remember { mutableStateOf(false) }
    var focusAfterBoundary by remember { mutableStateOf<FocusRequester?>(null) }
    LaunchedEffect(window.pageIndex) {
        focusAfterBoundary?.requestFocus()
        focusAfterBoundary = null
    }
    Column(modifier.padding(horizontal = 12.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween) {
            TextButton(
                onClick = {
                    if (previousFocused && window.pageIndex == 1) focusAfterBoundary = next
                    changePage(window.pageIndex - 1)
                },
                enabled = window.hasPrevious,
                modifier = Modifier.heightIn(min = 48.dp).focusRequester(previous)
                    .onFocusChanged { previousFocused = it.isFocused },
            ) { Text(stringResource(R.string.xr_page_previous)) }
            Text(
                stringResource(R.string.xr_page_range, window.startIndex + 1,
                    window.startIndex + window.items.size, window.total),
                Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                style = MaterialTheme.typography.labelLarge,
            )
            TextButton(
                onClick = {
                    if (nextFocused && window.pageIndex == window.pageCount - 2) focusAfterBoundary = previous
                    changePage(window.pageIndex + 1)
                },
                enabled = window.hasNext,
                modifier = Modifier.heightIn(min = 48.dp).focusRequester(next)
                    .onFocusChanged { nextFocused = it.isFocused },
            ) { Text(stringResource(R.string.xr_page_next)) }
        }
        if (selectedIndex >= 0 && selectedIndex / MANUAL_SERVER_PAGE_SIZE != window.pageIndex) {
            TextButton(onClick = showSelected, modifier = Modifier.heightIn(min = 48.dp)) {
                Text(stringResource(R.string.xr_page_selected))
            }
        }
    }
}

/** Process-local surrogates: never place profile fields, hashes or URLs in Compose state keys. */
internal class ManualServerKeys<T> {
    private var next = 0L
    private var keys: Map<T, Long> = emptyMap()

    fun replace(profiles: List<T>): Map<T, Long> {
        val prior = keys
        keys = buildMap(profiles.size) {
            for (profile in profiles) if (profile !in this) put(profile, prior[profile] ?: next++)
        }
        return keys
    }

    operator fun get(profile: T): Long = keys.getValue(profile)
}
