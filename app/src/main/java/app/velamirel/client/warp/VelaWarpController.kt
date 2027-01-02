package app.velamirel.client.warp

import android.content.Context
import android.os.Build
import app.velamirel.client.core.AwgEnrollmentResult
import app.velamirel.client.core.AwgTrafficState
import app.velamirel.client.core.MasqueStatusSnapshot
import app.velamirel.client.core.TunWarpConfigPayload
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaNative
import app.velamirel.client.core.warpFailureCode
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
import app.velamirel.client.vpn.PhysicalNetworkTracker
import app.velamirel.client.vpn.VelaVpnService
import com.google.gson.GsonBuilder
import com.google.gson.JsonParser
import com.mirrly.tgproxy.service.masque.MasqueNativeEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

internal enum class StoredWarpIdentity { MISSING, UNREADABLE, PRESENT }

internal fun storedWarpIdentity(saved: String?, encrypted: Boolean): StoredWarpIdentity = when {
    !saved.isNullOrBlank() -> StoredWarpIdentity.PRESENT
    encrypted -> StoredWarpIdentity.UNREADABLE
    else -> StoredWarpIdentity.MISSING
}

internal enum class MasqueInspection { VALID, REJECTED, UNKNOWN }

/** A missing or malformed JNI reply is not a rejection of the saved identity. */
internal fun masqueInspection(envelope: String?): MasqueInspection {
    if (envelope.isNullOrBlank()) return MasqueInspection.UNKNOWN
    val ok = runCatching { JsonParser.parseString(envelope).asJsonObject.get("ok")?.asJsonPrimitive }
        .getOrNull()?.takeIf { it.isBoolean } ?: return MasqueInspection.UNKNOWN
    return if (ok.asBoolean) MasqueInspection.VALID else MasqueInspection.REJECTED
}

data class WarpUiState(
    val mode: TunnelRoutingMode = TunnelRoutingMode.HYBRID_WARP_SPLIT,
    val awgEnrolled: Boolean = false,
    val masqueEnrolled: Boolean = false,
    val enrolling: Boolean = false,
    val warpPhase: Int = 0,
    val awgConnected: Boolean = false,
    val masqueStatus: MasqueStatusSnapshot? = null,
    val customAwgSummary: CustomAwgSummary? = null,
    val lastError: String? = null,
    val runtimeMode: TunnelRoutingMode? = null,
    val awgTraffic: AwgTrafficState = AwgTrafficState.NO_DATA,
) {
    internal val awgUnanswered: Boolean
        get() = runtimeMode == TunnelRoutingMode.FULL_WARP_AWG &&
            (awgTraffic == AwgTrafficState.STALLED || awgTraffic == AwgTrafficState.NO_RX)
}

sealed class CustomAwgImportOutcome {
    data class Success(
        val summary: CustomAwgSummary,
        val warnings: List<String> = emptyList(),
    ) : CustomAwgImportOutcome()

    data class Error(val code: String) : CustomAwgImportOutcome()
}

/** Only guard publication. Keystore and preferences must stay outside this lock. */
internal class AwgSummaryPublication(private val state: MutableStateFlow<WarpUiState>) {
    private var generation = 0L

    @Synchronized
    fun beginRead(): Long = ++generation

    @Synchronized
    fun finishRead(request: Long, summary: CustomAwgSummary?) {
        if (request == generation) state.update { it.copy(customAwgSummary = summary) }
    }

    @Synchronized
    fun profileChanged(summary: CustomAwgSummary?) {
        generation++
        state.update { it.copy(customAwgSummary = summary, lastError = if (summary != null) null else it.lastError) }
    }
}

/**
 * Off-UI-thread coordinator for Cloudflare WARP credentials (`AndroidKeyStore` AES-256-GCM),
 * routing mode selection (`DPI_ONLY`, `HYBRID_WARP_SPLIT`, `FULL_WARP_AWG`, `FULL_WARP_MASQUE`),
 * and `libmasquevpn.so` registration/license lifecycle.
 */
object VelaWarpController {
    private const val PREFS_NAME = "vela_mirel_prefs"
    private const val PREF_ROUTING_MODE = "tunnel_routing_mode_key"

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val enrollMutex = Mutex()
    private val gson = GsonBuilder().disableHtmlEscaping().create()

    private val _state = MutableStateFlow(WarpUiState())
    val state: StateFlow<WarpUiState> = _state.asStateFlow()
    private val customSummary = AwgSummaryPublication(_state)

    fun loadSavedState(context: Context): TunnelRoutingMode {
        val appCtx = context.applicationContext
        val prefs = appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val mode = TunnelRoutingMode.fromKey(prefs.getString(PREF_ROUTING_MODE, null))
        val hasAwg = WarpCredentialStore.hasAwgIdentity(appCtx)
        val hasMasque = WarpCredentialStore.hasMasqueIdentity(appCtx)
        _state.update {
            it.copy(
                mode = mode,
                awgEnrolled = hasAwg,
                masqueEnrolled = hasMasque,
            )
        }
        val request = customSummary.beginRead()
        if (WarpCredentialStore.hasCustomAwgProfile(appCtx)) {
            // Metadata alone can survive a lost key. Only publish the actual readable profile.
            scope.launch {
                val verified = runCatching { loadCustomAwgProfile(appCtx)?.toSummary() }.getOrNull()
                customSummary.finishRead(request, verified)
            }
        } else {
            customSummary.finishRead(request, null)
        }
        return mode
    }

    fun loadCustomAwgProfile(context: Context): CustomAwgProfile? {
        val raw = WarpCredentialStore.loadCustomAwgProfileJson(context.applicationContext) ?: return null
        return decodeCustomAwgProfile(raw)
    }

    private val customAwgTextFields = setOf(
        "label", "privateKey", "peerPublicKey", "presharedKey", "addressV4", "addressV6",
        "endpoint", "dns", "clientId", "i1", "i2", "i3", "i4", "i5",
    )

    // Missing optional fields use the profile constructor defaults. Explicit nulls would
    // override those defaults, including values used only later by buildTunWarpPayload.
    internal fun decodeCustomAwgProfile(raw: String): CustomAwgProfile? = runCatching {
        val record = JsonParser.parseString(raw).asJsonObject
        if (customAwgTextFields.any { field ->
                val value = record.get(field)
                value != null && (!value.isJsonPrimitive || !value.asJsonPrimitive.isString)
            }
        ) return@runCatching null
        gson.fromJson(record, CustomAwgProfile::class.java)?.takeIf {
            it.privateKey.isNotBlank() && it.peerPublicKey.isNotBlank() && it.endpoint.isNotBlank()
        }
    }.getOrNull()

    fun importCustomAwgConfig(
        context: Context,
        rawText: String,
        fileName: String = "",
        enableImmediately: Boolean = true,
    ): CustomAwgImportOutcome {
        val appCtx = context.applicationContext
        return when (val parsed = CustomAwgConfigParser.parse(rawText, fallbackLabel = fileName)) {
            is CustomAwgParseResult.Error -> CustomAwgImportOutcome.Error(parsed.code)
            is CustomAwgParseResult.Success -> {
                val saved = WarpCredentialStore.saveCustomAwgProfileJson(appCtx, gson.toJson(parsed.profile))
                if (!saved) {
                    return CustomAwgImportOutcome.Error("keystore_failed")
                }
                val summary = parsed.profile.toSummary()
                app.velamirel.client.core.ProtocolHistory.replaceProfile(appCtx)
                WarpCredentialStore.saveCustomAwgSummaryJson(appCtx, gson.toJson(summary))
                if (enableImmediately) {
                    val cur = VelaSettingsStore.load(appCtx)
                    VelaSettingsStore.save(appCtx, cur.copy(customAwgConfigEnabled = true))
                }
                customSummary.profileChanged(summary)
                if (VelaVpnService.isRunning.value) {
                    VelaVpnService.onLiveTuningChanged(appCtx)
                }
                CustomAwgImportOutcome.Success(summary = summary, warnings = parsed.warnings)
            }
        }
    }

    fun deleteCustomAwgConfig(context: Context) {
        val appCtx = context.applicationContext
        WarpCredentialStore.clearCustomAwgProfile(appCtx)
        app.velamirel.client.core.ProtocolHistory.replaceProfile(appCtx)
        WarpCredentialStore.clearCustomAwgSummary(appCtx)
        val cur = VelaSettingsStore.load(appCtx)
        if (cur.customAwgConfigEnabled) {
            VelaSettingsStore.save(appCtx, cur.copy(customAwgConfigEnabled = false))
        }
        customSummary.profileChanged(null)
        if (VelaVpnService.isRunning.value) {
            VelaVpnService.onLiveTuningChanged(appCtx)
        }
    }

    fun cycleMode(context: Context) {
        setMode(context, _state.value.mode.next())
    }

    fun resolveModeForNetwork(
        tuning: VelaTuningSettings,
        isMobile: Boolean,
        fallback: TunnelRoutingMode,
    ): TunnelRoutingMode {
        if (!tuning.modeSplitByNetwork) return fallback
        val raw = if (isMobile) tuning.mobileRoutingMode else tuning.wifiRoutingMode
        return if (raw.isBlank()) fallback else TunnelRoutingMode.fromKey(raw)
    }

    fun syncSavedModeOnly(context: Context, mode: TunnelRoutingMode) {
        val appCtx = context.applicationContext
        appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(PREF_ROUTING_MODE, mode.key)
            .apply()
        _state.update { it.copy(mode = mode, lastError = null) }
    }

    internal fun syncTuningForManualModeSelection(
        current: VelaTuningSettings,
        mode: TunnelRoutingMode,
        isMobile: Boolean,
    ): VelaTuningSettings {
        val nextOpMode = when (mode) {
            TunnelRoutingMode.DPI_ONLY -> "dpi_only"
            TunnelRoutingMode.HYBRID_WARP_SPLIT -> "auto_mixed"
            TunnelRoutingMode.FULL_WARP_AWG,
            TunnelRoutingMode.FULL_WARP_MASQUE,
            -> "warp_only"
        }
        var updated = if (current.engineOperatingMode != nextOpMode) {
            current.copy(engineOperatingMode = nextOpMode)
        } else {
            current
        }
        if (updated.modeSplitByNetwork) {
            updated = if (isMobile) {
                if (updated.mobileRoutingMode != mode.key) updated.copy(mobileRoutingMode = mode.key) else updated
            } else {
                if (updated.wifiRoutingMode != mode.key) updated.copy(wifiRoutingMode = mode.key) else updated
            }
        }
        return updated
    }

    internal fun restoreManualModeSelection(
        before: VelaTuningSettings,
        selected: VelaTuningSettings,
        current: VelaTuningSettings,
    ): VelaTuningSettings {
        // Keep unrelated edits and network slots changed independently while the engine was starting.
        fun restore(old: String, written: String, now: String) = if (old != written && now == written) old else now
        return current.copy(
            engineOperatingMode = restore(before.engineOperatingMode, selected.engineOperatingMode, current.engineOperatingMode),
            wifiRoutingMode = restore(before.wifiRoutingMode, selected.wifiRoutingMode, current.wifiRoutingMode),
            mobileRoutingMode = restore(before.mobileRoutingMode, selected.mobileRoutingMode, current.mobileRoutingMode),
        )
    }

    fun setMode(context: Context, mode: TunnelRoutingMode) {
        val appCtx = context.applicationContext
        var rollback: (() -> Unit)? = null
        VelaVpnService.onLiveRoutingModeChanged(appCtx, mode, undoSelection = { rollback?.invoke() }) {
            val cur = VelaSettingsStore.load(appCtx)
            val previousMode = _state.value.mode
            val isMobile = if (VelaVpnService.isRunning.value) {
                // The callback may still be waiting for tunnelMutex to update the cached context.
                VelaVpnService.autopilotSnapshot()?.takeIf { it.network != null }?.isMobile
                    ?: VelaVpnService.currentNetworkContext().first
            } else {
                PhysicalNetworkTracker.detectActivePhysicalLinkFlags(appCtx).first
            }
            val updated = syncTuningForManualModeSelection(cur, mode, isMobile)
            if (updated != cur) {
                VelaSettingsStore.save(appCtx, updated)
            }
            rollback = {
                val latest = VelaSettingsStore.load(appCtx)
                val restored = restoreManualModeSelection(cur, updated, latest)
                if (restored != latest) VelaSettingsStore.save(appCtx, restored)
                syncSavedModeOnly(appCtx, previousMode)
            }
            syncSavedModeOnly(appCtx, mode)
        }
    }

    fun refreshIdentity(context: Context) {
        val appCtx = context.applicationContext
        scope.launch {
            var anyUpdated = false
            enrollMutex.withLock {
                _state.update { it.copy(enrolling = true, lastError = null) }
                // Non-destructive refresh: keep existing valid credentials if offline / re-enroll fails
                val awgRes = enrollAwgLocked(appCtx)
                val masqueRes = enrollMasqueLocked(appCtx)
                anyUpdated = awgRes != null || masqueRes != null
                val hasAwg = awgRes != null || WarpCredentialStore.hasAwgIdentity(appCtx)
                val hasMasque = masqueRes != null || WarpCredentialStore.hasMasqueIdentity(appCtx)
                _state.update {
                    it.copy(
                        enrolling = false,
                        awgEnrolled = hasAwg,
                        masqueEnrolled = hasMasque,
                        lastError = if (!anyUpdated) it.lastError ?: "WARP enroll pending network" else null,
                    )
                }
            }
            if (anyUpdated && VelaVpnService.isRunning.value) {
                VelaVpnService.onLiveRoutingModeChanged(appCtx, _state.value.mode, forceRestart = true)
            }
        }
    }

    suspend fun ensureAwgIdentity(context: Context): AwgEnrollmentResult? = enrollMutex.withLock {
        val appCtx = context.applicationContext
        val saved = WarpCredentialStore.loadAwgIdentityJson(appCtx)
        when (storedWarpIdentity(saved, WarpCredentialStore.hasAwgIdentity(appCtx))) {
            StoredWarpIdentity.MISSING -> return@withLock enrollAwgLocked(appCtx)
            StoredWarpIdentity.PRESENT -> {
                val parsed = VelaNative.parseAwgEnrollmentJson(saved)
                if (parsed != null && parsed.privateKey.isNotBlank()) {
                    _state.update { it.copy(awgEnrolled = true, lastError = null) }
                    return@withLock parsed
                }
            }
            StoredWarpIdentity.UNREADABLE -> Unit
        }
        // Only an explicit user refresh can replace an unreadable stored identity.
        _state.update { it.copy(lastError = "warp_storage_read") }
        null
    }

    suspend fun ensureMasqueIdentityJson(context: Context): String? = enrollMutex.withLock {
        val appCtx = context.applicationContext
        val saved = WarpCredentialStore.loadMasqueIdentityJson(appCtx)?.takeIf { it.isNotBlank() }
        if (storedWarpIdentity(saved, WarpCredentialStore.hasMasqueIdentity(appCtx)) == StoredWarpIdentity.UNREADABLE) {
            _state.update { it.copy(lastError = "warp_storage_read") }
            return@withLock null
        }
        if (saved != null) {
            if (!MasqueNativeEngine.ensureLoaded()) {
                _state.update { it.copy(lastError = "warp_engine_load") }
                return@withLock null
            }
            val inspected = runCatching { MasqueNativeEngine.nativeInspectIdentity(saved) }.getOrNull()
            when (masqueInspection(inspected)) {
                MasqueInspection.VALID -> {
                    _state.update { it.copy(masqueEnrolled = true, lastError = null) }
                    return@withLock saved
                }
                MasqueInspection.UNKNOWN -> {
                    _state.update { it.copy(lastError = "masque_inspect") }
                    return@withLock null
                }
                MasqueInspection.REJECTED -> {
                    // The encrypted record is replaced only by a successful save, never cleared on failure.
                    VelaNative.appendHostLog("masque", "cached identity rejected; re-enrolling")
                    _state.update { it.copy(masqueEnrolled = false) }
                }
            }
        }
        return@withLock enrollMasqueLocked(appCtx)
    }

    fun bindMasqueLicense(context: Context, licenseKey: String, onDone: (Boolean, String?) -> Unit) {
        val appCtx = context.applicationContext
        scope.launch {
            val res = enrollMutex.withLock {
                val stored = WarpCredentialStore.loadMasqueIdentityJson(appCtx)
                val idJson = if (storedWarpIdentity(stored, WarpCredentialStore.hasMasqueIdentity(appCtx)) ==
                    StoredWarpIdentity.MISSING
                ) enrollMasqueLocked(appCtx) else stored
                if (idJson.isNullOrBlank() || !MasqueNativeEngine.ensureLoaded()) {
                    false to "MASQUE identity unavailable"
                } else {
                    val reply = runCatching {
                        MasqueNativeEngine.nativeBindLicense(idJson, licenseKey.trim(), Build.MODEL ?: "Android")
                    }.getOrNull()
                    if (reply.isNullOrBlank()) {
                        false to "MASQUE bind failed"
                    } else {
                        parseAndSaveMasqueEnvelope(appCtx, reply)
                    }
                }
            }
            if (res.first && VelaVpnService.isRunning.value && _state.value.mode == TunnelRoutingMode.FULL_WARP_MASQUE) {
                VelaVpnService.onLiveRoutingModeChanged(appCtx, _state.value.mode, forceRestart = true)
            }
            onDone(res.first, null)
        }
    }

    fun unbindMasqueLicense(context: Context, onDone: (Boolean, String?) -> Unit) {
        val appCtx = context.applicationContext
        scope.launch {
            val res = enrollMutex.withLock {
                val idJson = WarpCredentialStore.loadMasqueIdentityJson(appCtx)
                if (idJson.isNullOrBlank() || !MasqueNativeEngine.ensureLoaded()) {
                    false to "MASQUE identity unavailable"
                } else {
                    val reply = runCatching {
                        MasqueNativeEngine.nativeUnbindLicense(idJson, Build.MODEL ?: "Android")
                    }.getOrNull()
                    if (reply.isNullOrBlank()) {
                        false to "MASQUE unbind failed"
                    } else {
                        parseAndSaveMasqueEnvelope(appCtx, reply)
                    }
                }
            }
            if (res.first && VelaVpnService.isRunning.value && _state.value.mode == TunnelRoutingMode.FULL_WARP_MASQUE) {
                VelaVpnService.onLiveRoutingModeChanged(appCtx, _state.value.mode, forceRestart = true)
            }
            onDone(res.first, null)
        }
    }

    fun updateRuntimeTelemetry(
        runtimeMode: TunnelRoutingMode?,
        warpPhase: Int,
        awgConnected: Boolean,
        masqueStatus: MasqueStatusSnapshot? = null,
        activeModeOverride: TunnelRoutingMode? = null,
        awgTraffic: AwgTrafficState = AwgTrafficState.NO_DATA,
    ) {
        _state.update { cur ->
            cur.copy(
                mode = activeModeOverride ?: cur.mode,
                lastError = if (activeModeOverride != null && activeModeOverride != cur.mode) null else cur.lastError,
                runtimeMode = runtimeMode,
                warpPhase = warpPhase,
                awgConnected = awgConnected,
                masqueStatus = masqueStatus,
                awgTraffic = if (runtimeMode == TunnelRoutingMode.FULL_WARP_AWG) awgTraffic else AwgTrafficState.NO_DATA,
            )
        }
    }

    fun buildTunWarpPayload(
        mode: TunnelRoutingMode,
        identity: AwgEnrollmentResult?,
        networkKey: String,
        screenOn: Boolean,
        customSplitDomains: String = "",
        customBypassDomains: String = "",
        customEndpoint: String = "",
        awgJunkPreset: String = "auto",
        awgI1Preset: String = "auto",
        disableI1Decoy: Boolean = false,
        ipv4Only: Boolean = false,
        customProfile: CustomAwgProfile? = null,
        customFallbackCfEndpoints: Boolean = true,
        telegramWebViaAwg: Boolean = false,
    ): TunWarpConfigPayload {
        val rustModeCode = when (mode) {
            TunnelRoutingMode.HYBRID_WARP_SPLIT -> 1
            TunnelRoutingMode.FULL_WARP_AWG -> 2
            TunnelRoutingMode.DPI_ONLY -> if (telegramWebViaAwg) 3 else 0
            TunnelRoutingMode.FULL_WARP_MASQUE -> 0
        }
        if (rustModeCode == 0) {
            return TunWarpConfigPayload(
                mode = 0,
                networkKey = networkKey,
                customBypassDomains = customBypassDomains,
                screenOn = screenOn,
            )
        }
        if (customProfile != null &&
            customProfile.privateKey.isNotBlank() &&
            customProfile.peerPublicKey.isNotBlank() &&
            customProfile.endpoint.isNotBlank()
        ) {
            val strictEp = !customProfile.isCloudflareWarp || !customFallbackCfEndpoints
            val hasCustomI = customProfile.customICount() > 0
            return TunWarpConfigPayload(
                mode = rustModeCode,
                privateKey = customProfile.privateKey,
                peerPublicKey = customProfile.peerPublicKey,
                presharedKey = customProfile.presharedKey,
                clientId = customProfile.clientId,
                addressV4 = customProfile.addressV4.ifBlank { "172.16.0.2" },
                addressV6 = if (ipv4Only) "" else customProfile.addressV6,
                customEndpoint = customProfile.endpoint,
                strictCustomEndpoint = strictEp,
                networkKey = networkKey,
                customSplitDomains = customSplitDomains,
                customBypassDomains = customBypassDomains,
                isCloudflareAnycast = customProfile.isCloudflareWarp,
                s1 = customProfile.s1,
                s2 = customProfile.s2,
                s3 = customProfile.s3,
                s4 = customProfile.s4,
                jc = customProfile.jc,
                jmin = customProfile.jmin,
                jmax = customProfile.jmax,
                h1 = customProfile.h1,
                h1Max = customProfile.effectiveH1Max(),
                h2 = customProfile.h2,
                h2Max = customProfile.effectiveH2Max(),
                h3 = customProfile.h3,
                h3Max = customProfile.effectiveH3Max(),
                h4 = customProfile.h4,
                h4Max = customProfile.effectiveH4Max(),
                customDnsV4 = customProfile.firstDnsV4(),
                customI1 = customProfile.i1,
                customI2 = customProfile.i2,
                customI3 = customProfile.i3,
                customI4 = customProfile.i4,
                customI5 = customProfile.i5,
                disableJunk = customProfile.jc == 0,
                screenOn = screenOn,
                awgI1Preset = if (hasCustomI) "custom" else "off",
                disableI1Decoy = !hasCustomI,
            )
        }
        if (identity == null || identity.privateKey.isBlank()) {
            return TunWarpConfigPayload(
                mode = 0,
                networkKey = networkKey,
                customBypassDomains = customBypassDomains,
                screenOn = screenOn,
            )
        }
        val (jc, jmin, jmax, disableJunk) = when (awgJunkPreset) {
            "jc4_40_70" -> Quad(4, 40, 70, false)
            "jc5_100_200" -> Quad(5, 100, 200, false)
            "jc6_50_220" -> Quad(6, 50, 220, false)
            "jc8_24_88" -> Quad(8, 24, 88, false)
            "off" -> Quad(0, 0, 0, true)
            else -> Quad(3, 40, 90, false)
        }
        val cleanI1 = awgI1Preset.trim().lowercase().ifEmpty { "auto" }
        val effectiveDisableI1 = disableI1Decoy || cleanI1 == "off"
        return TunWarpConfigPayload(
            mode = rustModeCode,
            privateKey = identity.privateKey,
            peerPublicKey = identity.peerPublicKey,
            clientId = identity.clientId,
            addressV4 = identity.addressV4,
            addressV6 = if (ipv4Only) "" else identity.addressV6,
            customEndpoint = customEndpoint,
            networkKey = networkKey,
            customSplitDomains = customSplitDomains,
            customBypassDomains = customBypassDomains,
            isCloudflareAnycast = true,
            s1 = 0,
            s2 = 0,
            jc = jc,
            jmin = jmin,
            jmax = jmax,
            disableJunk = disableJunk,
            screenOn = screenOn,
            awgI1Preset = cleanI1,
            disableI1Decoy = effectiveDisableI1,
        )
    }

    private data class Quad(val jc: Int, val jmin: Int, val jmax: Int, val disableJunk: Boolean)

    private fun enrollAwgLocked(appCtx: Context): AwgEnrollmentResult? {
        val res = VelaNative.enrollWarpAwgIdentity(Build.MODEL ?: "Android") ?: run {
            _state.update { it.copy(lastError = "AWG enroll failed") }
            return null
        }
        if (!res.ok || res.privateKey.isBlank()) {
            val err = warpFailureCode(res.error)
            VelaNative.appendHostLog("awg", "enrollAwgLocked failed")
            _state.update { it.copy(lastError = err) }
            return null
        }
        val saved = WarpCredentialStore.saveAwgIdentityJson(appCtx, gson.toJson(res))
        if (!saved) {
            VelaNative.appendHostLog("awg", "KeyStore save failed for AWG identity")
        }
        _state.update { it.copy(awgEnrolled = saved, lastError = if (saved) null else "KeyStore save failed") }
        return res
    }

    private fun enrollMasqueLocked(appCtx: Context): String? {
        if (!MasqueNativeEngine.ensureLoaded()) {
            _state.update { it.copy(lastError = "warp_engine_load") }
            VelaNative.appendHostLog("masque", "libmasquevpn.so failed to load")
            return null
        }
        val raw = runCatching { MasqueNativeEngine.nativeRegisterFree(Build.MODEL ?: "Android") }.getOrNull()
        if (raw.isNullOrBlank()) {
            _state.update { it.copy(lastError = "MASQUE enroll failed") }
            VelaNative.appendHostLog("masque", "nativeRegisterFree returned empty")
            return null
        }
        val (ok, err) = parseAndSaveMasqueEnvelope(appCtx, raw)
        if (!ok) {
            _state.update { it.copy(lastError = err ?: "MASQUE enroll failed") }
            VelaNative.appendHostLog("masque", "nativeRegisterFree rejected")
            return null
        }
        val saved = WarpCredentialStore.loadMasqueIdentityJson(appCtx)
        if (saved != null) {
            val inspected = runCatching { MasqueNativeEngine.nativeInspectIdentity(saved) }.getOrNull()
            val summary = summarizeMasqueInspect(inspected)
            VelaNative.appendHostLog("masque", "registerFree ok; inspect=$summary")
        }
        return saved
    }

    private fun summarizeMasqueInspect(rawEnvelope: String?): String {
        if (rawEnvelope.isNullOrBlank()) return "null"
        return runCatching {
            val obj = JsonParser.parseString(rawEnvelope).asJsonObject
            val ok = obj.get("ok")?.let { runCatching { it.asBoolean }.getOrDefault(false) } ?: false
            val accountType = obj.get("accountType")?.let { runCatching { it.asString }.getOrNull() }.orEmpty().ifBlank { "?" }
            val ipv4 = obj.get("ipv4")?.let { runCatching { it.asString }.getOrNull() }.orEmpty().ifBlank { "-" }
            val ipv6 = obj.get("ipv6")?.let { runCatching { it.asString }.getOrNull() }.orEmpty().ifBlank { "-" }
            "ok=$ok accountType=$accountType ipv4=$ipv4 ipv6=$ipv6"
        }.getOrDefault("invalid")
    }

    private fun parseAndSaveMasqueEnvelope(appCtx: Context, rawEnvelope: String): Pair<Boolean, String?> {
        return runCatching {
            val obj = JsonParser.parseString(rawEnvelope).asJsonObject
            val ok = obj.get("ok")?.let { runCatching { it.asBoolean }.getOrDefault(false) } ?: false
            if (ok) {
                val idJson = obj.get("identityJson")?.let { runCatching { it.asString }.getOrNull() }.orEmpty()
                if (idJson.isNotBlank()) {
                    val saved = WarpCredentialStore.saveMasqueIdentityJson(appCtx, idJson)
                    if (!saved) {
                        _state.update { it.copy(lastError = "KeyStore save failed") }
                        return false to "KeyStore save failed"
                    }
                    _state.update { it.copy(masqueEnrolled = true, lastError = null) }
                    return true to null
                }
            }
            val err = warpFailureCode(obj.get("error")?.let { runCatching { it.asString }.getOrNull() })
            _state.update { it.copy(lastError = err) }
            false to err
        }.getOrElse { false to "MASQUE enroll failed" }
    }
}
