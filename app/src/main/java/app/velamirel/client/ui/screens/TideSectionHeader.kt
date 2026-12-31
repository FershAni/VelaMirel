package app.velamirel.client.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.runtime.movableContentOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.adaptiveMaxWidth

@Composable
internal fun TideSectionLayout(
    title: String,
    detailTitle: String? = null,
    onBack: () -> Unit = {},
    secondarySpacing: Dp = 0.dp,
    primary: @Composable ColumnScope.() -> Unit,
    secondary: @Composable ColumnScope.() -> Unit,
) {
    val touch = tideOnPhone()
    val primaryScroll = rememberScrollState()
    val menuScroll = rememberScrollState()
    val detailScroll = key(detailTitle) { rememberScrollState() }
    val scroll = if (detailTitle == null) menuScroll else detailScroll
    // Keep editors and dialogs alive when a resizable window crosses the breakpoint.
    val body = remember {
        movableContentOf<Dp, @Composable ColumnScope.() -> Unit> { spacing, content ->
            Column(
                Modifier.fillMaxWidth().padding(top = spacing),
                verticalArrangement = Arrangement.spacedBy(spacing),
                content = content,
            )
        }
    }
    BoxWithConstraints(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        val split = wideVelaWindow(maxWidth, maxHeight)
        val banner = when {
            // Align the first actions across both columns for directional focus on TV.
            !touch || maxHeight < 400.dp -> 0.dp
            split -> minOf(maxHeight * .24f, 166.dp)
            maxWidth >= 600.dp || maxHeight < 440.dp -> minOf(maxHeight * .27f, 180.dp)
            else -> null
        }
        if (split) {
            Row(Modifier.fillMaxSize()) {
                Column(Modifier.weight(1f).fillMaxHeight().verticalScroll(primaryScroll), horizontalAlignment = Alignment.End) {
                    Column(Modifier.adaptiveMaxWidth(720.dp).fillMaxWidth().padding(bottom = 24.dp)) {
                        TideSectionHeader(title, bannerHeight = banner)
                        primary()
                    }
                }
                Column(Modifier.weight(1f).fillMaxHeight().verticalScroll(scroll)) {
                    Column(Modifier.adaptiveMaxWidth(720.dp).fillMaxWidth().padding(bottom = 24.dp)) {
                        if (detailTitle != null) TideSectionHeader(detailTitle, onBack = onBack, bannerHeight = 0.dp)
                        body(secondarySpacing, secondary)
                    }
                }
            }
        } else {
            val limit = if (maxWidth >= 600.dp) 840.dp else 540.dp
            Column(Modifier.fillMaxSize().verticalScroll(scroll), horizontalAlignment = Alignment.CenterHorizontally) {
                Column(Modifier.adaptiveMaxWidth(limit).fillMaxWidth().padding(bottom = 24.dp)) {
                    TideSectionHeader(detailTitle ?: title, onBack = if (detailTitle == null) null else onBack, bannerHeight = banner)
                    if (detailTitle == null) primary()
                    body(secondarySpacing, secondary)
                }
            }
        }
    }
}

@Composable
private fun TideSectionHeader(
    title: String,
    bannerHeight: Dp?,
    onBack: (() -> Unit)? = null,
) {
    val colors = LocalVelaPalette.current
    val classic = app.velamirel.client.ui.mirrly.LocalClassicAppearance.current || bannerHeight == 0.dp
    val config = LocalConfiguration.current
    val compact = config.screenHeightDp < 540 || onBack != null || config.screenWidthDp >= 600
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(if (classic) 0.dp else (-22).dp)) {
        if (!classic) Image(
            painterResource(if (colors.isLight) R.drawable.tide_header_day else R.drawable.tide_header_night),
            contentDescription = null,
            contentScale = if (bannerHeight == null) ContentScale.FillBounds else ContentScale.Crop,
            modifier = Modifier.fillMaxWidth().then(
                if (bannerHeight == null) Modifier.aspectRatio(if (compact) 3.35f else 2.6f)
                else Modifier.height(bannerHeight),
            ),
        )
        Row(
            Modifier.fillMaxWidth()
                .then(if (classic) Modifier else Modifier.background(colors.bg, RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp)))
                .padding(start = if (onBack == null) 22.dp else 7.dp, end = 18.dp, top = 9.dp)
                .heightIn(min = 48.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (onBack != null) IconButton(onClick = onBack) {
                Icon(painterResource(R.drawable.ic_tide_back), stringResource(R.string.action_back_sections),
                    tint = colors.textPrimary)
            }
            Text(
                title, Modifier.weight(1f).semantics { heading() }, color = colors.textPrimary,
                fontSize = if (onBack == null) 25.sp else 21.sp, lineHeight = 28.sp,
                fontWeight = FontWeight.Bold, letterSpacing = (-.5).sp,
            )
        }
    }
}
