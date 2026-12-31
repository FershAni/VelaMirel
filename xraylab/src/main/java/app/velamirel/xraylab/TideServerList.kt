package app.velamirel.xraylab

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
internal fun ServerHelp(hybrid: Boolean, scope: @Composable () -> Unit) {
    var visible by remember { mutableStateOf(false) }
    val title = stringResource(R.string.tide_server_help)
    IconButton(onClick = { visible = true }) {
        Box(Modifier.size(23.dp).border(1.5.dp, MaterialTheme.colorScheme.primary, CircleShape)
            .clearAndSetSemantics { contentDescription = title }, contentAlignment = Alignment.Center) {
            // Keep the symbol inside its ring at every system font scale.
            Text("?", fontSize = with(LocalDensity.current) { 15.dp.toSp() },
                lineHeight = with(LocalDensity.current) { 18.dp.toSp() }, fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary)
        }
    }
    if (visible) AlertDialog(
        onDismissRequest = { visible = false },
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.xd_manual))
                Text(stringResource(R.string.xr_probe_hint))
                Text(stringResource(dashboardScope(hybrid)))
                scope()
            }
        },
        confirmButton = {
            TextButton(onClick = { visible = false }) { Text(stringResource(R.string.xr_close_preview)) }
        },
    )
}

@Composable
internal fun EmptyCatalog(subscriptions: Boolean, hint: String?, enabled: Boolean, action: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    HubCard {
        Column(Modifier.fillMaxWidth().padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            HubBadge(if (subscriptions) Mark.STACK else Mark.SERVER)
            Text(
                stringResource(if (subscriptions) R.string.tide_empty_subscriptions else R.string.tide_empty_servers),
                style = MaterialTheme.typography.titleMedium, color = colors.onSurface,
            )
            if (hint != null) Text(hint, style = MaterialTheme.typography.bodyMedium, color = colors.onSurfaceVariant)
            Button(onClick = action, enabled = enabled, shape = MaterialTheme.shapes.medium,
                modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp)) {
                Text(stringResource(if (subscriptions) R.string.xd_add else R.string.xd_manage),
                    textAlign = TextAlign.Center)
            }
            if (subscriptions) Hint(stringResource(R.string.xr_txt_hint))
        }
    }
}

@Composable
internal fun ServerFilters(vm: XrayViewModel, count: Int, editable: Boolean) {
    val colors = MaterialTheme.colorScheme
    FlowRow(
        Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(
            stringResource(R.string.xa_manual_count, count),
            Modifier.align(Alignment.CenterVertically).padding(end = 10.dp, top = 8.dp, bottom = 8.dp)
                .semantics { heading() },
            color = colors.onBackground, style = MaterialTheme.typography.titleMedium,
        )
        if (count > 1 || vm.byAddress) FilterChip(
            selected = vm.byAddress, enabled = editable,
            onClick = { vm.arrange(vm.transport, !vm.byAddress) },
            label = { Text(stringResource(R.string.xa_address_sort)) },
            shape = MaterialTheme.shapes.medium,
        )
    }
    if (vm.transports.size > 1) FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FilterChip(
            selected = vm.transport == null, enabled = editable,
            onClick = { vm.arrange(null, vm.byAddress) },
            label = { Text(stringResource(R.string.xa_all)) },
        )
        vm.transports.forEach { transport ->
            FilterChip(
                selected = vm.transport == transport, enabled = editable,
                onClick = { vm.arrange(transport, vm.byAddress) },
                label = { Text(transport.uppercase()) },
            )
        }
    }
}

@Composable
internal fun TideServerRow(
    server: Profile, position: Int, selected: Boolean, editable: Boolean,
    focused: Boolean, modifier: Modifier, select: () -> Unit,
    actions: @Composable () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val surface = if (selected) colors.primary.copy(alpha = .065f).compositeOver(colors.surface) else colors.surface
    val outline = when {
        focused -> BorderStroke(2.dp, colors.primary)
        selected -> BorderStroke(1.dp, colors.primary.copy(alpha = .68f))
        colors.surface.luminance() < .5f -> BorderStroke(1.dp, colors.outlineVariant.copy(alpha = .75f))
        else -> null
    }
    Surface(Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.medium, color = surface, border = outline) {
        Column {
            Row(
                modifier.fillMaxWidth()
                    .selectable(selected, enabled = editable, role = Role.RadioButton, onClick = select)
                    .heightIn(min = 72.dp).padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                if (LocalDensity.current.fontScale <= 1.6f) HubBadge(Mark.SERVER)
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(stringResource(R.string.xr_target, server.host, server.port),
                        style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold,
                        color = colors.onSurface)
                    Hint(stringResource(R.string.xr_server, position, server.connectionLabel()))
                }
                RadioButton(selected, onClick = null, enabled = editable)
            }
            if (selected) {
                Column(Modifier.fillMaxWidth().padding(start = 14.dp, end = 14.dp, bottom = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    actions()
                    Hint(stringResource(R.string.tide_probe_only))
                }
            }
        }
    }
}

@Composable
internal fun ServerActions(ready: Boolean, probe: () -> Unit, connect: () -> Unit) {
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val stacked = maxWidth < 270.dp * LocalDensity.current.fontScale
        val check: @Composable (Modifier) -> Unit = { modifier ->
            OutlinedButton(onClick = probe, enabled = ready, shape = MaterialTheme.shapes.medium,
                modifier = modifier.heightIn(min = 48.dp), contentPadding = PaddingValues(8.dp)) {
                Text(stringResource(R.string.xr_check), textAlign = TextAlign.Center)
            }
        }
        val start: @Composable (Modifier) -> Unit = { modifier ->
            Button(onClick = connect, enabled = ready, shape = MaterialTheme.shapes.medium,
                modifier = modifier.heightIn(min = 48.dp), contentPadding = PaddingValues(8.dp)) {
                Text(stringResource(R.string.xr_connect), textAlign = TextAlign.Center)
            }
        }
        if (stacked) Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            check(Modifier.fillMaxWidth())
            start(Modifier.fillMaxWidth())
        } else Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            check(Modifier.weight(1f))
            start(Modifier.weight(1f))
        }
    }
}
