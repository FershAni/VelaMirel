package app.velamirel.client.ui.screens

import android.view.KeyEvent
import androidx.annotation.StringRes
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.input.InputMode
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalInputModeManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.ui.TvFocusHelper
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyActionRow
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyHairlineDivider
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class LicenseDocument(@param:StringRes val title: Int, val asset: String) {
    APP(R.string.license_app, "LICENSE"),
    THIRD_PARTY(R.string.license_third_party, "THIRD_PARTY_LICENSES.txt"),
    XRAY(R.string.license_xray, "xray-notices.txt"),
    ZXING(R.string.license_zxing, "zxing-core-notices.txt"),
}

@Composable
internal fun OpenSourceLicenses() {
    var visible by rememberSaveable { mutableStateOf(false) }
    var reading by rememberSaveable { mutableStateOf(false) }
    var selected by rememberSaveable { mutableStateOf(LicenseDocument.APP) }
    MirrlyActionRow(
        iconRes = R.drawable.ic_tide_profiles,
        title = stringResource(R.string.open_source_licenses),
        trailingChevron = true,
        onClick = { visible = true },
    )
    val dismiss: () -> Unit = {
        if (reading) reading = false else visible = false
    }
    val hostInput = LocalInputModeManager.current
    MirrlyBottomSheet(
        visible = visible,
        onDismiss = dismiss,
        title = stringResource(if (reading) selected.title else R.string.licenses_title),
        headerClose = false,
    ) {
        val context = LocalContext.current
        val dialogInput = LocalInputModeManager.current
        val focus = remember { FocusRequester() }
        LaunchedEffect(reading) {
            // A new dialog can still report touch mode after a D-pad click in the activity.
            if (hostInput.inputMode == InputMode.Keyboard || dialogInput.inputMode == InputMode.Keyboard ||
                TvFocusHelper.isTvOrTouchlessDevice(context)
            ) {
                focus.requestFocus()
            }
        }
        if (reading) {
            LicenseReader(selected, focus, dismiss)
        } else {
            Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
                LicenseDocument.entries.forEach { document ->
                    if (document != LicenseDocument.APP) MirrlyHairlineDivider()
                    val target = if (document == selected) Modifier.focusRequester(focus) else Modifier
                    Box(target.focusProperties { canFocus = true }) {
                        MirrlyActionRow(
                            iconRes = R.drawable.ic_tide_profiles,
                            title = stringResource(document.title),
                            trailingChevron = true,
                            onClick = {
                                selected = document
                                reading = true
                            },
                        )
                    }
                }
            }
            MirrlyOutlinePill(
                label = stringResource(R.string.action_close),
                active = false,
                modifier = Modifier.align(Alignment.End).padding(top = 12.dp).focusProperties { canFocus = true },
                onClick = dismiss,
            )
        }
    }
}

@Composable
private fun ColumnScope.LicenseReader(document: LicenseDocument, focus: FocusRequester, onBack: () -> Unit) {
    val assets = LocalContext.current.assets
    val blocks by produceState<List<String>?>(null, document, assets) {
        value = withContext(Dispatchers.IO) {
            try {
                // Keep text layout bounded even for the full dependency notices.
                assets.open(document.asset).bufferedReader().useLines { lines ->
                    lines.chunked(10) { it.joinToString("\n") }.toList()
                }
            } catch (_: IOException) {
                emptyList()
            }
        }
    }
    val palette = LocalVelaPalette.current
    val list = rememberLazyListState()
    val scope = rememberCoroutineScope()
    val content = blocks
    LazyColumn(Modifier.fillMaxWidth().weight(1f), state = list) {
        if (content.isNullOrEmpty()) {
            item {
                Text(
                    stringResource(if (content == null) R.string.license_loading else R.string.license_read_error),
                    color = palette.textPrimary,
                )
            }
        } else {
            items(content) { Text(it, color = palette.textPrimary, fontSize = 16.sp, lineHeight = 24.sp) }
        }
    }
    MirrlyOutlinePill(
        label = stringResource(R.string.tide_mode_back),
        active = false,
        modifier = Modifier.align(Alignment.End).padding(top = 12.dp).focusRequester(focus)
            .focusProperties { canFocus = true }
            .onPreviewKeyEvent { event ->
                val key = event.nativeKeyEvent
                val delta = reportScrollDelta(key.keyCode, list.layoutInfo.viewportSize.height)
                    ?: return@onPreviewKeyEvent false
                if (key.action == KeyEvent.ACTION_DOWN) scope.launch { list.scrollBy(delta.toFloat()) }
                true
            },
        onClick = onBack,
    )
}
