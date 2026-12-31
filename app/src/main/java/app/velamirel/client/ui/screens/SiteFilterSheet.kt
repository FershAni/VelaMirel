package app.velamirel.client.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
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
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import app.velamirel.client.settings.SiteEdit
import app.velamirel.client.settings.SiteEditError
import app.velamirel.client.settings.SiteFilterRules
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

// Keep ordinary edits across Activity recreation without putting an unbounded paste in a Bundle.
private val siteDraftSaver = Saver<String, String>(
    save = { draft -> draft.takeIf { it.length <= 65_536 } },
    restore = { it },
)

/** A callback from an old tab must never move sites in the newly selected list. */
internal fun editSiteTab(
    renderedTab: Int,
    activeTab: Int,
    warp: List<String>,
    bypass: List<String>,
    input: String,
): SiteEdit? = when {
    renderedTab != activeTab -> null
    activeTab == 0 -> SiteFilterRules.add(warp, bypass, input)
    activeTab == 1 -> SiteFilterRules.add(bypass, warp, input, addingWarp = false)
    else -> null
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SiteFilterSheet(
    visible: Boolean,
    initialWarpDomainsCsv: String,
    initialBypassDomainsCsv: String,
    onDismiss: () -> Unit,
    onApply: (warpDomainsCsv: String, bypassDomainsCsv: String) -> Unit,
) {
    if (!visible) return
    val palette = LocalVelaPalette.current
    var activeTab by rememberSaveable { mutableIntStateOf(0) }
    var draftInput by rememberSaveable(stateSaver = siteDraftSaver) { mutableStateOf("") }
    val initialWarp = remember(initialWarpDomainsCsv) { VelaSettingsStore.normalizeDomainList(initialWarpDomainsCsv) }
    val initialBypass = remember(initialBypassDomainsCsv) { VelaSettingsStore.normalizeDomainList(initialBypassDomainsCsv) }
    var warpDomains by rememberSaveable(initialWarp) { mutableStateOf(initialWarp) }
    var bypassDomains by rememberSaveable(initialBypass) { mutableStateOf(initialBypass) }
    val existingConflict = remember(warpDomains, bypassDomains) {
        SiteFilterRules.directParent(warpDomains, bypassDomains)
    }
    var feedback by remember { mutableStateOf<SiteEdit?>(null) }
    var pendingInput by remember { mutableStateOf(false) }
    var confirmClear by remember { mutableStateOf(false) }
    var discard by remember { mutableStateOf(false) }
    val renderedTab = activeTab
    val currentDomains = if (renderedTab == 0) warpDomains else bypassDomains
    val clearArmed = confirmClear

    LaunchedEffect(confirmClear) {
        if (confirmClear) {
            kotlinx.coroutines.delay(4_000)
            confirmClear = false
        }
    }

    fun requestClose() {
        confirmClear = false
        if (discard) discard = false
        else if (warpDomains != initialWarp || bypassDomains != initialBypass || draftInput.isNotBlank()) discard = true
        else onDismiss()
    }

    MirrlyBottomSheet(
        visible = visible,
        onDismiss = ::requestClose,
        title = stringResource(if (discard) R.string.site_filter_unsaved else R.string.site_filter_title),
        headerClose = !discard,
    ) {
        // The dialog owns its own focus and IME. The Activity cannot clear this field.
        val focus = LocalFocusManager.current
        val keyboard = LocalSoftwareKeyboardController.current
        fun selectTab(index: Int) {
            if (activeTab == index) return
            if (draftInput.isNotBlank()) {
                pendingInput = true
                return
            }
            activeTab = index
            feedback = null
            pendingInput = false
            confirmClear = false
            focus.clearFocus()
        }

        fun addDomainsToActive(raw: String, fromInput: Boolean = false): Boolean {
            // Read both lists at tap time, including earlier edits in the same frame.
            if (discard || raw.isBlank()) return false
            val edit = editSiteTab(renderedTab, activeTab, warpDomains, bypassDomains, raw) ?: return false
            feedback = edit
            pendingInput = false
            confirmClear = false
            if (edit.error != null) return false
            warpDomains = if (activeTab == 0) edit.selected else edit.other
            bypassDomains = if (activeTab == 1) edit.selected else edit.other
            if (fromInput) {
                draftInput = ""
                focus.clearFocus()
                keyboard?.hide()
            }
            return true
        }

        if (discard) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                MirrlyOutlinePill(stringResource(R.string.site_filter_keep), true, { discard = false })
                MirrlyOutlinePill(stringResource(R.string.site_filter_discard), false, onDismiss)
            }
            return@MirrlyBottomSheet
        }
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
                onClick = { selectTab(0) },
                modifier = Modifier.weight(1f),
            )
            MirrlyOutlinePill(
                label = bypassLabel,
                active = activeTab == 1,
                onClick = { selectTab(1) },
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
            if (existingConflict != null) {
                Text(
                    stringResource(R.string.site_direct_parent, existingConflict.parent, existingConflict.child),
                    color = palette.warning, fontSize = 12.sp, lineHeight = 16.sp,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = draftInput,
                    onValueChange = {
                        if (renderedTab != activeTab || discard) return@OutlinedTextField
                        draftInput = it
                        feedback = null
                        pendingInput = false
                        confirmClear = false
                    },
                    placeholder = {
                        Text(
                            text = stringResource(R.string.site_rule_hint),
                            color = palette.textMuted, fontSize = 13.sp,
                        )
                    },
                    singleLine = true,
                    isError = feedback?.error != null,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = {
                        if (draftInput.isNotBlank()) addDomainsToActive(draftInput, fromInput = true)
                        else focus.clearFocus()
                    }),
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
                    onClick = { addDomainsToActive(draftInput, fromInput = true) },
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
                                    if (renderedTab != activeTab || discard) return@springPress
                                    feedback = null
                                    confirmClear = false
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

        val edit = feedback
        if (pendingInput || edit != null) {
            val message = if (pendingInput) {
                stringResource(R.string.site_filter_save_blocked)
            } else {
                val result = checkNotNull(edit)
                when {
                    result.blockedBy != null -> stringResource(
                        R.string.site_direct_parent_rejected, result.blockedBy.parent, result.blockedBy.child,
                    )
                    result.error == SiteEditError.FULL -> stringResource(R.string.site_too_many, SiteFilterRules.MAX_SITES)
                    result.error == SiteEditError.INVALID -> stringResource(R.string.site_bad_input)
                    result.hosts.size == 1 -> stringResource(
                        when {
                            result.moved > 0 -> R.string.site_moved
                            result.added > 0 -> R.string.site_added
                            else -> R.string.site_duplicate
                        }, result.hosts.first(),
                    )
                    result.moved + result.added == 0 -> stringResource(R.string.site_duplicates)
                    else -> stringResource(R.string.site_added_count, result.added, result.moved)
                }
            }
            Text(
                text = message,
                color = if (pendingInput || edit?.error != null) palette.warning else palette.primary,
                fontSize = 12.sp, lineHeight = 16.sp,
                maxLines = if (edit?.blockedBy != null) Int.MAX_VALUE else 2, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 8.dp).heightIn(max = 86.dp).verticalScroll(rememberScrollState()),
            )
        }
        Spacer(Modifier.height(12.dp))
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.End),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            MirrlyOutlinePill(
                label = stringResource(if (confirmClear) R.string.site_clear_confirm else R.string.action_clear),
                active = confirmClear,
                enabled = currentDomains.isNotEmpty(),
                accentColor = if (currentDomains.isNotEmpty()) palette.warning else Color.Transparent,
                onClick = {
                    if (renderedTab != activeTab || discard) return@MirrlyOutlinePill
                    if (!clearArmed || !confirmClear) confirmClear = true
                    else {
                        if (activeTab == 0) warpDomains = emptyList() else bypassDomains = emptyList()
                        feedback = null
                        confirmClear = false
                    }
                },
            )
            MirrlyOutlinePill(
                label = stringResource(R.string.action_apply_selection),
                active = true,
                onClick = {
                    if (renderedTab != activeTab || discard) return@MirrlyOutlinePill
                    if (draftInput.isBlank() || addDomainsToActive(draftInput, fromInput = true)) {
                        onApply(
                            VelaSettingsStore.formatDomainList(warpDomains),
                            VelaSettingsStore.formatDomainList(bypassDomains),
                        )
                    }
                },
            )
        }
    }
}
