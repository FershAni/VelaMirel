package app.velamirel.client.ui.screens

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal enum class SettingsModeNotice(@param:StringRes val summary: Int, @param:StringRes val description: Int) {
    VPN_TO_PROXY(R.string.settings_next_proxy, R.string.settings_vpn_to_proxy),
    XRAY_TO_PROXY(R.string.settings_next_proxy, R.string.settings_xray_to_proxy),
    VPN_AND_PROXY(R.string.settings_both_active, R.string.settings_both_detail),
    XRAY_AND_PROXY(R.string.settings_xray_both_active, R.string.settings_xray_both_detail),
    PROXY_ON(R.string.settings_proxy_running, R.string.settings_proxy_running_detail),
    PROXY_TO_VPN(R.string.settings_next_vpn, R.string.settings_proxy_to_vpn),
}

internal fun settingsModeNotice(
    mode: String,
    vpnActive: Boolean,
    xrayActive: Boolean,
    socksActive: Boolean,
): SettingsModeNotice? = when {
    mode != "proxy" -> if (socksActive && !vpnActive && !xrayActive) SettingsModeNotice.PROXY_TO_VPN else null
    xrayActive -> if (socksActive) SettingsModeNotice.XRAY_AND_PROXY else SettingsModeNotice.XRAY_TO_PROXY
    vpnActive -> if (socksActive) SettingsModeNotice.VPN_AND_PROXY else SettingsModeNotice.VPN_TO_PROXY
    socksActive -> SettingsModeNotice.PROXY_ON
    else -> null
}

internal fun parseProxyPort(raw: String): Int? =
    raw.trim().takeIf { value -> value.all { it in '0'..'9' } }?.toIntOrNull()?.takeIf { it in 1024..65535 }

internal fun VelaTuningSettings.forgetWarpAddress() = copy(
    customWarpEndpoint = "",
    warpEndpointPreset = if (warpEndpointPreset == "custom") "auto" else warpEndpointPreset,
)

/** Reflects VelaVpnService.newTunBuilder and countAllowedVpnApps. Xray owns a different VPN. */
internal data class VpnAppRules(
    val onlySelected: Boolean,
    val manual: Set<String>,
    val system: Set<String>,
    val automatic: Set<String>,
) {
    fun direct(packages: Set<String>): Set<String> = if (onlySelected) {
        packages - manual
    } else {
        packages.intersect(system + manual + automatic)
    }

    @Composable
    fun summary(): String = when {
        onlySelected -> stringResource(R.string.app_filter_summary_only, manual.size)
        manual.isNotEmpty() && automatic.isNotEmpty() -> stringResource(R.string.settings_manual_auto, manual.size)
        manual.isNotEmpty() -> stringResource(R.string.app_filter_summary_except, manual.size)
        automatic.isNotEmpty() -> stringResource(R.string.app_filter_summary_all_ru)
        else -> stringResource(R.string.app_filter_summary_all)
    }
}

internal fun vpnAppRules(tuning: VelaTuningSettings, self: String): VpnAppRules {
    val only = tuning.appListType == "whitelist"
    return VpnAppRules(
        onlySelected = only,
        manual = if (only || tuning.appListType == "blacklist") tuning.excludedPackages - self else emptySet(),
        system = if (only) emptySet() else setOf(
            self, "com.android.vending", "com.android.captiveportallogin", "com.google.android.captiveportallogin",
        ),
        automatic = if (!only && tuning.bypassRuApps) VelaSettingsStore.DEFAULT_RU_EXCLUDED_PACKAGES else emptySet(),
    )
}

@Composable
internal fun DirectAppsSheet(rules: VpnAppRules, xrayActive: Boolean, onDismiss: () -> Unit) {
    val palette = LocalVelaPalette.current
    val context = LocalContext.current
    val packages by produceState<Map<String, String>?>(null, context, rules) {
        value = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            @Suppress("DEPRECATION")
            val installed = runCatching { pm.getInstalledApplications(0) }.getOrNull()
                ?: return@withContext emptyMap()
            val indexed = installed.associateBy { it.packageName }
            rules.direct(indexed.keys).associateWith { pkg ->
                runCatching { pm.getApplicationLabel(indexed.getValue(pkg)).toString() }.getOrDefault(pkg)
            }.toList().sortedBy { it.second.lowercase() }.toMap()
        }
    }
    MirrlyBottomSheet(visible = true, onDismiss = onDismiss, title = stringResource(R.string.settings_direct_apps)) {
        LazyColumn(Modifier.fillMaxWidth().weight(1f, fill = false), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    if (xrayActive) Text(stringResource(R.string.settings_filter_xray), color = palette.primary)
                    Text(rules.summary(), color = palette.textPrimary, fontSize = 15.sp)
                    Text(
                        stringResource(if (rules.onlySelected) R.string.settings_direct_other else R.string.settings_direct_system),
                        color = palette.textPrimary, fontSize = 14.sp,
                    )
                    Text(stringResource(R.string.settings_direct_scope), color = palette.textMuted, fontSize = 13.sp)
                }
            }
            val visible = packages
            if (visible.isNullOrEmpty()) {
                item {
                    Text(
                        stringResource(if (visible == null) R.string.loading_apps_list else R.string.settings_no_visible_apps),
                        color = palette.textMuted,
                    )
                }
            } else {
                items(visible.keys.toList(), key = { it }) { pkg ->
                    val reason = when {
                        rules.onlySelected -> R.string.settings_not_selected
                        pkg in rules.system -> R.string.settings_system_exception
                        pkg in rules.manual && pkg in rules.automatic -> R.string.settings_manual_and_auto
                        pkg in rules.manual -> R.string.settings_manual
                        else -> R.string.settings_auto_ru
                    }
                    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                        Text(visible.getValue(pkg), color = palette.textPrimary, fontSize = 15.sp)
                        Text(pkg, color = palette.textMuted, fontSize = 12.sp)
                        Text(stringResource(reason), color = palette.primary, fontSize = 13.sp)
                    }
                }
            }
        }
    }
}
