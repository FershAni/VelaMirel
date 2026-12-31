package app.velamirel.client.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.ui.mirrly.LocalVelaPalette

@Composable
internal fun sectionWidthLimit() =
    if (tideOnPhone() && LocalConfiguration.current.screenWidthDp >= 600) 760.dp else 540.dp

@Composable
internal fun TideSectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    onBack: (() -> Unit)? = null,
) {
    val colors = LocalVelaPalette.current
    val classic = app.velamirel.client.ui.mirrly.LocalClassicAppearance.current
    val config = LocalConfiguration.current
    val compact = config.screenHeightDp < 540 || onBack != null || config.screenWidthDp >= 600
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(if (classic) 0.dp else (-22).dp)) {
        if (!classic) Image(
            painterResource(if (colors.isLight) R.drawable.tide_header_day else R.drawable.tide_header_night),
            contentDescription = null,
            contentScale = ContentScale.FillBounds,
            modifier = Modifier.fillMaxWidth().aspectRatio(if (compact) 3.35f else 2.6f),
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
