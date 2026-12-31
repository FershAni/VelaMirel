package app.velamirel.client.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconToggleButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Fill
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.velamirel.client.R
import app.velamirel.client.core.MasqueSni
import app.velamirel.client.ui.mirrly.velaFocusBorder

private enum class SniGroup(val tag: String, val label: Int) {
    ALL("sni-all", R.string.sni_all),
    RUSSIAN("sni-ru", R.string.sni_ru),
    FOREIGN("sni-foreign", R.string.sni_foreign),
    FAVORITES("sni-favorites", R.string.sni_favorites),
    MINE("sni-mine", R.string.sni_mine),
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ColumnScope.SniCatalog(state: SniPickerState) {
    var query by remember { mutableStateOf("") }
    var group by remember { mutableStateOf(SniGroup.ALL) }
    val library = state.library
    val editable = state.ready && !state.busy && !state.running
    val colors = MaterialTheme.colorScheme
    OutlinedTextField(
        value = query, onValueChange = { query = it },
        modifier = Modifier.fillMaxWidth().testTag("sni-search"),
        label = { Text(stringResource(R.string.sni_search)) },
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
    )
    FlowRow(
        Modifier.fillMaxWidth().selectableGroup(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        for (option in SniGroup.entries) {
            val selected = option == group
            val shape = MaterialTheme.shapes.medium
            Box(
                Modifier.testTag(option.tag).velaFocusBorder(shape, Color.Transparent, 0.dp)
                    .clip(shape).background(if (selected) colors.primary else colors.surfaceVariant)
                    .selectable(selected, role = Role.Tab) { group = option }
                    .sizeIn(minWidth = 48.dp, minHeight = 48.dp).padding(horizontal = 12.dp, vertical = 6.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    stringResource(option.label), style = MaterialTheme.typography.labelLarge,
                    color = if (selected) colors.onPrimary else colors.onSurfaceVariant,
                )
            }
        }
    }

    val needle = query.trim()
    val names = remember(group, needle, library) {
        val source = when (group) {
            SniGroup.ALL -> MasqueSni.presets + library.custom
            SniGroup.RUSSIAN -> MasqueSni.russian
            SniGroup.FOREIGN -> MasqueSni.foreign
            SniGroup.FAVORITES -> library.favorites
            SniGroup.MINE -> library.custom
        }
        source.filter { it.contains(needle, ignoreCase = true) }
    }
    if (names.isEmpty()) {
        Text(stringResource(R.string.sni_empty), Modifier.testTag("sni-empty"), color = colors.onSurfaceVariant)
    } else {
        Column(Modifier.fillMaxWidth().selectableGroup()) {
            names.forEachIndexed { index, name ->
                key(name) {
                    if (index > 0) HorizontalDivider(color = colors.outlineVariant)
                    SniDomain(
                        name, selected = state.choice == name, favorite = name in library.favorites,
                        custom = name in library.custom, enabled = editable,
                        choose = { state.choose(name) }, star = { state.favorite(name) }, remove = { state.remove(name) },
                    )
                }
            }
        }
    }
}

@Composable
private fun SniDomain(
    name: String, selected: Boolean, favorite: Boolean, custom: Boolean, enabled: Boolean,
    choose: () -> Unit, star: () -> Unit, remove: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val shape = MaterialTheme.shapes.medium
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Row(
            Modifier.weight(1f).testTag("sni-$name").velaFocusBorder(shape, Color.Transparent, 0.dp)
                .clip(shape).selectable(selected, enabled = enabled, role = Role.RadioButton, onClick = choose)
                .heightIn(min = 48.dp).padding(horizontal = 8.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            RadioButton(selected = selected, onClick = null, enabled = enabled)
            Text(name, style = MaterialTheme.typography.bodyLarge)
        }
        val starLabel = stringResource(if (favorite) R.string.sni_star_remove else R.string.sni_star_add, name)
        IconToggleButton(
            checked = favorite, onCheckedChange = { star() }, enabled = enabled,
            modifier = Modifier.size(48.dp).testTag("sni-star-$name")
                .velaFocusBorder(CircleShape, Color.Transparent, 0.dp).semantics { contentDescription = starLabel },
        ) {
            val ink = if (favorite) colors.primary else colors.onSurfaceVariant
            Canvas(Modifier.size(24.dp)) {
                scale(size.width / 24f, pivot = Offset.Zero) {
                    drawPath(starPath, ink, style = if (favorite) Fill else Stroke(1.8f, join = StrokeJoin.Round))
                }
            }
        }
        if (custom) {
            val removeLabel = stringResource(R.string.sni_remove, name)
            IconButton(
                onClick = remove, enabled = enabled,
                modifier = Modifier.size(48.dp).testTag("sni-remove-$name")
                    .velaFocusBorder(CircleShape, Color.Transparent, 0.dp).semantics { contentDescription = removeLabel },
            ) {
                Canvas(Modifier.size(20.dp)) {
                    val d = size.width * .23f
                    val ink = colors.onSurfaceVariant
                    drawLine(ink, Offset(d, d), Offset(size.width - d, size.height - d), 2.dp.toPx(), StrokeCap.Round)
                    drawLine(ink, Offset(d, size.height - d), Offset(size.width - d, d), 2.dp.toPx(), StrokeCap.Round)
                }
            }
        }
    }
}

private val starPath = Path().apply {
    moveTo(12f, 2f)
    lineTo(15f, 8.6f)
    lineTo(22f, 9.5f)
    lineTo(17f, 14.5f)
    lineTo(18.2f, 21.5f)
    lineTo(12f, 18f)
    lineTo(5.8f, 21.5f)
    lineTo(7f, 14.5f)
    lineTo(2f, 9.5f)
    lineTo(9f, 8.6f)
    close()
}
