package app.velamirel.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.velamirel.client.R
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.ui.mirrly.LocalVelaPalette
import app.velamirel.client.ui.mirrly.MirrlyBottomSheet
import app.velamirel.client.ui.mirrly.MirrlyOutlinePill
import app.velamirel.client.ui.mirrly.springPress
import app.velamirel.client.ui.mirrly.velaFocusBorder

private val PRESET_WARP_FORUMS = listOf(
    "4pda.to",
    "ntc.party",
    "rutracker.org",
)

private val PRESET_WARP_SOCIAL = listOf(
    "instagram.com",
    "facebook.com",
    "x.com",
    "medium.com",
    "patreon.com",
)

private val PRESET_WARP_AI = listOf(
    "chatgpt.com",
    "openai.com",
    "claude.ai",
    "gemini.google.com",
    "proton.me",
)

private val PRESET_RU_BANKS = listOf(
    "gosuslugi.ru",
    "sberbank.ru",
    "online.sberbank.ru",
    "tbank.ru",
    "vtb.ru",
    "alfabank.ru",
    "nalog.gov.ru",
)

private val PRESET_RU_MARKETS = listOf(
    "ozon.ru",
    "wildberries.ru",
    "wb.ru",
    "market.yandex.ru",
    "avito.ru",
)

private val PRESET_RU_MEDIA = listOf(
    "vk.com",
    "kinopoisk.ru",
    "yandex.ru",
    "dzen.ru",
    "rutube.ru",
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SiteFilterSheet(
    visible: Boolean,
    initialWarpDomainsCsv: String,
    initialBypassDomainsCsv: String,
    onDismiss: () -> Unit,
    onApply: (warpDomainsCsv: String, bypassDomainsCsv: String) -> Unit,
) {
    val palette = LocalVelaPalette.current
    var activeTab by remember { mutableIntStateOf(0) } // 0 = via WARP, 1 = direct bypass
    var draftInput by remember { mutableStateOf("") }
    var warpDomains by remember { mutableStateOf(VelaSettingsStore.normalizeDomainList(initialWarpDomainsCsv)) }
    var bypassDomains by remember { mutableStateOf(VelaSettingsStore.normalizeDomainList(initialBypassDomainsCsv)) }

    LaunchedEffect(visible, initialWarpDomainsCsv, initialBypassDomainsCsv) {
        if (visible) {
            warpDomains = VelaSettingsStore.normalizeDomainList(initialWarpDomainsCsv)
            bypassDomains = VelaSettingsStore.normalizeDomainList(initialBypassDomainsCsv)
            draftInput = ""
        }
    }

    fun addDomainsToActive(raw: String) {
        val parsed = VelaSettingsStore.normalizeDomainList(raw)
        if (parsed.isEmpty()) return
        if (activeTab == 0) {
            val merged = LinkedHashSet<String>(warpDomains)
            merged.addAll(parsed)
            warpDomains = merged.take(256)
            // Mutual exclusion: moving a site to "via WARP" removes it from direct bypass
            val addedSet = parsed.toSet()
            bypassDomains = bypassDomains.filterNot { it in addedSet }
        } else {
            val merged = LinkedHashSet<String>(bypassDomains)
            merged.addAll(parsed)
            bypassDomains = merged.take(256)
            // Mutual exclusion: moving a site to direct bypass removes it from "via WARP"
            val addedSet = parsed.toSet()
            warpDomains = warpDomains.filterNot { it in addedSet }
        }
    }

    val currentDomains = if (activeTab == 0) warpDomains else bypassDomains

    MirrlyBottomSheet(
        visible = visible,
        onDismiss = onDismiss,
        title = stringResource(R.string.site_filter_title),
    ) {
        // 2-way selector tabs: via WARP vs direct bypass
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            val warpLabel = if (warpDomains.isEmpty()) {
                stringResource(R.string.site_filter_tab_warp)
            } else {
                "${stringResource(R.string.site_filter_tab_warp)} (${warpDomains.size})"
            }
            val bypassLabel = if (bypassDomains.isEmpty()) {
                stringResource(R.string.site_filter_tab_bypass)
            } else {
                "${stringResource(R.string.site_filter_tab_bypass)} (${bypassDomains.size})"
            }
            MirrlyOutlinePill(
                label = warpLabel,
                active = activeTab == 0,
                onClick = { activeTab = 0 },
                modifier = Modifier.weight(1f),
            )
            MirrlyOutlinePill(
                label = bypassLabel,
                active = activeTab == 1,
                onClick = { activeTab = 1 },
                modifier = Modifier.weight(1f),
            )
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = stringResource(
                    if (activeTab == 0) R.string.site_filter_warp_desc else R.string.site_filter_desc
                ),
                color = palette.textMuted,
                fontSize = 12.sp,
                lineHeight = 16.sp,
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = draftInput,
                    onValueChange = { draftInput = it },
                    placeholder = {
                        Text(
                            text = stringResource(
                                if (activeTab == 0) R.string.site_filter_warp_hint else R.string.site_filter_hint
                            ),
                            color = palette.textMuted,
                            fontSize = 13.sp,
                        )
                    },
                    singleLine = true,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedTextColor = palette.textPrimary,
                        unfocusedTextColor = palette.textPrimary,
                        focusedBorderColor = palette.primary,
                        unfocusedBorderColor = palette.border,
                        cursorColor = palette.primary,
                    ),
                    modifier = Modifier.weight(1f),
                )
                MirrlyOutlinePill(
                    label = stringResource(R.string.action_add),
                    active = draftInput.isNotBlank(),
                    enabled = draftInput.isNotBlank(),
                    onClick = {
                        addDomainsToActive(draftInput)
                        draftInput = ""
                    },
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = stringResource(R.string.site_filter_presets_label),
                    color = palette.textMuted,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.Medium,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (activeTab == 0) {
                        MirrlyOutlinePill(
                            label = stringResource(R.string.site_preset_forums),
                            active = false,
                            onClick = { addDomainsToActive(PRESET_WARP_FORUMS.joinToString(",")) },
                        )
                        MirrlyOutlinePill(
                            label = stringResource(R.string.site_preset_social),
                            active = false,
                            onClick = { addDomainsToActive(PRESET_WARP_SOCIAL.joinToString(",")) },
                        )
                        MirrlyOutlinePill(
                            label = stringResource(R.string.site_preset_ai),
                            active = false,
                            onClick = { addDomainsToActive(PRESET_WARP_AI.joinToString(",")) },
                        )
                    } else {
                        MirrlyOutlinePill(
                            label = stringResource(R.string.site_preset_banks),
                            active = false,
                            onClick = { addDomainsToActive(PRESET_RU_BANKS.joinToString(",")) },
                        )
                        MirrlyOutlinePill(
                            label = stringResource(R.string.site_preset_markets),
                            active = false,
                            onClick = { addDomainsToActive(PRESET_RU_MARKETS.joinToString(",")) },
                        )
                        MirrlyOutlinePill(
                            label = stringResource(R.string.site_preset_media),
                            active = false,
                            onClick = { addDomainsToActive(PRESET_RU_MEDIA.joinToString(",")) },
                        )
                    }
                }
            }

            if (currentDomains.isEmpty()) {
                Text(
                    text = stringResource(
                        if (activeTab == 0) R.string.site_filter_warp_empty else R.string.site_filter_empty
                    ),
                    color = palette.textMuted,
                    fontSize = 12.sp,
                )
            } else {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    for (host in currentDomains) {
                        val chipShape = RoundedCornerShape(10.dp)
                        Surface(
                            shape = chipShape,
                            color = palette.primary.copy(alpha = 0.12f),
                            modifier = Modifier
                                .velaFocusBorder(chipShape, palette.primary.copy(alpha = 0.55f), 1.dp)
                                .springPress {
                                    if (activeTab == 0) {
                                        warpDomains = warpDomains.filterNot { it == host }
                                    } else {
                                        bypassDomains = bypassDomains.filterNot { it == host }
                                    }
                                },
                        ) {
                            Text(
                                text = "$host  ×",
                                color = palette.textPrimary,
                                fontSize = 12.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                            )
                        }
                    }
                }
            }

            Surface(
                shape = RoundedCornerShape(10.dp),
                color = palette.border.copy(alpha = 0.22f),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = stringResource(
                        if (activeTab == 0) R.string.site_filter_warp_note else R.string.site_filter_masque_note
                    ),
                    color = palette.textMuted,
                    fontSize = 11.5.sp,
                    lineHeight = 15.5.sp,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                )
            }
        }

        Spacer(Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.End),
        ) {
            MirrlyOutlinePill(
                label = stringResource(R.string.action_clear),
                active = false,
                enabled = currentDomains.isNotEmpty(),
                accentColor = if (currentDomains.isNotEmpty()) palette.warning else Color.Transparent,
                onClick = {
                    if (activeTab == 0) warpDomains = emptyList() else bypassDomains = emptyList()
                },
            )
            MirrlyOutlinePill(
                label = stringResource(R.string.action_apply_selection),
                active = true,
                onClick = {
                    if (draftInput.isNotBlank()) {
                        addDomainsToActive(draftInput)
                    }
                    onApply(
                        VelaSettingsStore.formatDomainList(warpDomains),
                        VelaSettingsStore.formatDomainList(bypassDomains),
                    )
                },
            )
        }
    }
}
