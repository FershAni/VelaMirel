package app.velamirel.client.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.core.MasqueAddress
import app.velamirel.client.core.MasqueEndpointSelector
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyExpandableEditorRow

private val masqueAddresses = (MasqueEndpointSelector.H3_HOSTS + MasqueEndpointSelector.H2_HOSTS).distinct()

@Composable
internal fun MasqueEndpointSettings(endpoint: String, onSelect: (String) -> Unit) {
    val invalid = stringResource(R.string.masque_invalid_address)
    val custom = endpoint.takeUnless { it in masqueAddresses }.orEmpty()
    Column {
        PillSelectorStringBlock(
            iconRes = R.drawable.ic_vela_warp,
            title = stringResource(R.string.masque_server),
            selectedKey = endpoint,
            options = listOf("" to stringResource(R.string.value_auto)) + masqueAddresses.map { it to it },
            onSelect = { if (it != endpoint) onSelect(it) },
        )
        Text(
            text = stringResource(if (endpoint.isEmpty()) R.string.masque_server_auto else R.string.masque_server_fixed),
            color = LocalVelaPalette.current.textMuted,
            fontSize = 14.sp,
            lineHeight = 20.sp,
            modifier = Modifier.padding(horizontal = 14.dp),
        )
        MirrlyExpandableEditorRow(
            iconRes = R.drawable.ic_vela_warp,
            title = stringResource(R.string.masque_custom_address),
            summaryValue = custom.ifEmpty { stringResource(R.string.masque_enter_address) },
            initialValue = custom,
            placeholder = stringResource(R.string.masque_enter_address),
            validationError = { if (MasqueAddress.normalize(it).isNullOrEmpty()) invalid else null },
            onSave = { value ->
                val ip = MasqueAddress.normalize(value)
                if (!ip.isNullOrEmpty() && ip != endpoint) onSelect(ip)
            },
        )
    }
}
