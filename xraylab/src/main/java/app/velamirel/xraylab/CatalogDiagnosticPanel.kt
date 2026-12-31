package app.velamirel.xraylab

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.border
import androidx.compose.foundation.focusable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.key
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect

@Composable
internal fun CatalogDiagnosticPanel(vm: XrayViewModel, enabled: Boolean, modifier: Modifier = Modifier) {
    // Leaving Servers, hiding the mode, or recreating its UI stops this screen-owned check.
    DisposableEffect(vm) { onDispose { vm.leaveCatalogDiagnostics() } }
    val state = vm.catalogDiagnostic
    val hidden = vm.profiles.isEmpty() && state == null
    var detailsOpen by remember(vm, state?.stage, hidden) { mutableStateOf(false) }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) {
        detailsOpen = false
        vm.leaveCatalogDiagnostics()
    }
    if (hidden) return
    val running = state?.stage == CatalogDiagnosticStage.RUNNING
    val continuing = state?.canContinue == true
    val details = stringResource(
        if (state?.stage == CatalogDiagnosticStage.COMPLETE) R.string.xr_check_results else R.string.xr_check_about,
    )
    Column(modifier.fillMaxWidth().padding(horizontal = 4.dp)) {
        if (state?.stage != CatalogDiagnosticStage.STOPPING) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                val shape = RoundedCornerShape(16.dp)
                // The batch owns vm.busy until the in-flight probe has drained.
                val actionable = running || (enabled && !vm.busy && !vm.otherVpn)
                val ink = if (actionable) colors.onSecondaryContainer else colors.onSurfaceVariant
                // Discard an in-flight press when Cancel changes back to Start or Continue.
                key(running, continuing) {
                    TextButton(
                        onClick = when {
                            running -> vm::cancelCatalogDiagnostics
                            continuing -> vm::continueCatalogDiagnostics
                            else -> vm::startCatalogDiagnostics
                        },
                        enabled = actionable,
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp).checkFocus(shape),
                        shape = shape,
                        colors = ButtonDefaults.textButtonColors(
                            containerColor = colors.secondaryContainer,
                            disabledContainerColor = colors.surface,
                        ),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                    ) {
                        HubIcon(Mark.PULSE, ink)
                        Spacer(Modifier.width(8.dp))
                        val label = when {
                            running -> R.string.xr_catalog_check_cancel
                            continuing -> R.string.xr_catalog_check_continue
                            else -> R.string.xr_catalog_check_start
                        }
                        Text(stringResource(label), color = ink, fontWeight = FontWeight.SemiBold)
                    }
                }
                if (!running) CheckInfo(details) { detailsOpen = true }
            }
        }
        if (state != null) DiagnosticStatus(state)
    }
    if (detailsOpen) {
        CheckDetails(details, state, vm.otherVpn) { detailsOpen = false }
    }
}

@Composable
private fun DiagnosticStatus(state: CatalogDiagnosticState) {
    val summary = state.summary
    val status = when (state.stage) {
        CatalogDiagnosticStage.RUNNING -> stringResource(R.string.xr_catalog_check_progress, summary.attempted, summary.total)
        CatalogDiagnosticStage.STOPPING -> stringResource(R.string.xr_catalog_check_stopping)
        CatalogDiagnosticStage.COMPLETE -> if (summary.attempted > 0) {
            stringResource(R.string.xr_check_summary, summary.exchanges, summary.attempted)
        } else {
            stringResource(R.string.xr_check_incomplete)
        }
        CatalogDiagnosticStage.CANCELLED -> stringResource(R.string.xr_catalog_check_cancelled)
        CatalogDiagnosticStage.UNAVAILABLE -> stringResource(R.string.xr_check_incomplete)
    }
    Text(
        status, Modifier.padding(horizontal = 8.dp, vertical = 4.dp).semantics { liveRegion = LiveRegionMode.Polite },
        style = MaterialTheme.typography.bodyMedium,
        color = if (state.stage == CatalogDiagnosticStage.UNAVAILABLE) colors.error else colors.onBackground,
    )
}

@Composable
private fun CheckInfo(label: String, open: () -> Unit) {
    val ink = colors.onSurfaceVariant
    IconButton(
        onClick = open,
        modifier = Modifier.size(48.dp).checkFocus(CircleShape).semantics { contentDescription = label },
    ) {
        Canvas(Modifier.size(22.dp)) {
            val unit = size.width / 22f
            drawCircle(ink, radius = 9 * unit, style = Stroke(width = 1.8f * unit))
            drawCircle(ink, radius = 1.2f * unit, center = Offset(center.x, 7 * unit))
            drawLine(ink, Offset(center.x, 10 * unit), Offset(center.x, 15 * unit), 2 * unit, StrokeCap.Round)
        }
    }
}

@Composable
private fun CheckDetails(title: String, state: CatalogDiagnosticState?, otherVpn: Boolean, dismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = dismiss,
        containerColor = colors.surface,
        shape = MaterialTheme.shapes.medium,
        text = {
            // Keep the heading in the scroll area so the close action fits in landscape at 200%.
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    title, Modifier.semantics { heading() }.padding(horizontal = 6.dp),
                    color = colors.onSurface, style = MaterialTheme.typography.titleMedium,
                )
                if (state?.stage == CatalogDiagnosticStage.COMPLETE) {
                    val summary = state.summary
                    CheckDetail(stringResource(R.string.xr_catalog_check_done, summary.exchanges, summary.attempted, summary.total))
                    CheckDetail(stringResource(R.string.xr_catalog_check_coverage, state.checked, state.catalogTotal))
                    if (summary.budgetReached) {
                        CheckDetail(stringResource(
                            R.string.xr_catalog_check_budget, CATALOG_DIAGNOSTIC_BUDGET_SECONDS,
                            summary.total - summary.attempted,
                        ))
                    }
                    if (summary.available > summary.total) {
                        CheckDetail(stringResource(R.string.xr_catalog_check_capped, summary.total, summary.available - summary.total))
                    }
                }
                if (state?.stage == CatalogDiagnosticStage.UNAVAILABLE) {
                    CheckDetail(stringResource(R.string.xr_catalog_check_unavailable))
                }
                if (otherVpn) CheckDetail(stringResource(R.string.xr_other_vpn))
                CheckDetail(stringResource(
                    R.string.xr_catalog_check_scope, CATALOG_DIAGNOSTIC_LIMIT, CATALOG_DIAGNOSTIC_BUDGET_SECONDS,
                ))
            }
        },
        confirmButton = {
            TextButton(onClick = dismiss, modifier = Modifier.heightIn(min = 48.dp).checkFocus(CircleShape)) {
                Text(stringResource(R.string.xr_close_preview), color = colors.primary)
            }
        },
    )
}

@Composable
private fun CheckDetail(text: String) {
    Text(
        text,
        Modifier.fillMaxWidth().checkFocus(MaterialTheme.shapes.small).focusable().padding(6.dp),
        color = colors.onSurface, style = MaterialTheme.typography.bodyMedium,
    )
}

@Composable
private fun Modifier.checkFocus(shape: Shape): Modifier {
    var focused by remember { mutableStateOf(false) }
    val focus = if (colors.background.luminance() > .5f) Color(0xFFA24200) else Color(0xFFFFDA91)
    return onFocusChanged { focused = it.isFocused }
        .then(if (focused) Modifier.border(3.dp, focus, shape) else Modifier)
}
