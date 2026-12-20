package app.velamirel.client.warp

import android.content.Context
import android.os.Build
import app.velamirel.client.core.AwgEnrollmentResult
import app.velamirel.client.core.MasqueStatusSnapshot
import app.velamirel.client.core.TunWarpConfigPayload
import app.velamirel.client.core.TunnelRoutingMode
import app.velamirel.client.core.VelaNative
import app.velamirel.client.settings.VelaSettingsStore
import app.velamirel.client.settings.VelaTuningSettings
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
)

sealed class CustomAwgImportOutcome {
    data class Success(
        val summary: CustomAwgSummary,
        val warnings: List<String> = emptyList(),
    ) : CustomAwgImportOutcome()

    data class Error(val code: String) : CustomAwgImportOutcome()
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

    fun loadSavedState(context: Context): TunnelRoutingMode {
        val appCtx = context.applicationContext
        val prefs = appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val mode = TunnelRoutingMode.fromKey(prefs.getString(PREF_ROUTING_MODE, null))
        val hasAwg = WarpCredentialStore.hasAwgIdentity(appCtx)
        val hasMasque = WarpCredentialStore.hasMasqueIdentity(appCtx)
        val customSummary = loadCustomAwgSummary(appCtx)
        _state.update {
            it.copy(
                mode = mode,
                awgEnrolled = hasAwg,
                masqueEnrolled = hasMasque,
                customAwgSummary = customSummary,
            )
        }
        return mode
    }

    fun loadCustomAwgSummary(context: Context): CustomAwgSummary? {
        val raw = WarpCredentialStore.loadCustomAwgSummaryJson(context.applicationContext) ?: return null
        return runCatching {
            gson.fromJson(raw, CustomAwgSummary::class.java)
        }.getOrNull()?.takeIf { it.endpoint.isNotBlank() }
    }

    fun loadCustomAwgProfile(context: Context): CustomAwgProfile? {
        val raw = WarpCredentialStore.loadCustomAwgProfileJson(context.applicationContext) ?: return null
        return runCatching {
            gson.fromJson(raw, CustomAwgProfile::class.java)
        }.getOrNull()?.takeIf { it.privateKey.isNotBlank() && it.peerPublicKey.isNotBlank() && it.endpoint.isNotBlank() }
    }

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
                WarpCredentialStore.saveCustomAwgSummaryJson(appCtx, gson.toJson(summary))
                if (enableImmediately) {
                    val cur = VelaSettingsStore.load(appCtx)
                    VelaSettingsStore.save(appCtx, cur.copy(customAwgConfigEnabled = true))
                }
                _state.update { it.copy(customAwgSummary = summary, lastError = null) }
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
        WarpCredentialStore.clearCustomAwgSummary(appCtx)
        val cur = VelaSettingsStore.load(appCtx)
        if (cur.customAwgConfigEnabled) {
            VelaSettingsStore.save(appCtx, cur.copy(customAwgConfigEnabled = false))
        }
        _state.update { it.copy(customAwgSummary = null) }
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

    fun setMode(context: Context, mode: TunnelRoutingMode) {
        val appCtx = context.applicationContext
        appCtx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(PREF_ROUTING_MODE, mode.key)
            .apply()
        _state.update { it.copy(mode = mode, lastError = null) }
        scope.launch {
            VelaVpnService.onLiveRoutingModeChanged(appCtx, mode)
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
                        lastError = if (!anyUpdated) "WARP enroll pending network" else null,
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
        WarpCredentialStore.loadAwgIdentityJson(appCtx)?.let { savedJson ->
            val parsed = VelaNative.parseAwgEnrollmentJson(savedJson)
            if (parsed != null && parsed.privateKey.isNotBlank()) {
                _state.update { it.copy(awgEnrolled = true) }
                return@withLock parsed
            }
        }
        return@withLock enrollAwgLocked(appCtx)
    }

    suspend fun ensureMasqueIdentityJson(context: Context): String? = enrollMutex.withLock {
        val appCtx = context.applicationContext
        val saved = WarpCredentialStore.loadMasqueIdentityJson(appCtx)?.takeIf { it.isNotBlank() }
        if (saved != null) {
            if (!MasqueNativeEngine.ensureLoaded()) {
                return@withLock null
            }
            val inspectedRaw = runCatching { MasqueNativeEngine.nativeInspectIdentity(saved) }.getOrNull()
            val parsedObj = inspectedRaw?.let {
                runCatching { JsonParser.parseString(it).takeIf { el -> el.isJsonObject }?.asJsonObject }.getOrNull()
            }
            val ok = parsedObj?.get("ok")?.let { runCatching { it.asBoolean }.getOrDefault(false) } ?: false
            if (ok) {
                _state.update { it.copy(masqueEnrolled = true) }
                return@withLock saved
            }
            val errMsg = parsedObj?.get("error")?.let { runCatching { it.asString }.getOrNull() }
                ?.takeIf { it.isNotBlank() } ?: "inspect_null"
            VelaNative.appendHostLog("masque", "cached identity rejected ($errMsg); re-enrolling")
            val reenrolled = enrollMasqueLocked(appCtx)
            if (reenrolled != null) {
                return@withLock reenrolled
            }
            WarpCredentialStore.clearMasqueIdentity(appCtx)
            _state.update { it.copy(masqueEnrolled = false) }
            return@withLock null
        }
        return@withLock enrollMasqueLocked(appCtx)
    }

    fun bindMasqueLicense(context: Context, licenseKey: String, onDone: (Boolean, String?) -> Unit) {
        val appCtx = context.applicationContext
        scope.launch {
            val res = enrollMutex.withLock {
                val idJson = WarpCredentialStore.loadMasqueIdentityJson(appCtx) ?: enrollMasqueLocked(appCtx)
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
            onDone(res.first, res.second)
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
            onDone(res.first, res.second)
        }
    }

    fun updateRuntimeTelemetry(
        warpPhase: Int,
        awgConnected: Boolean,
        masqueStatus: MasqueStatusSnapshot? = null,
        activeModeOverride: TunnelRoutingMode? = null,
    ) {
        _state.update { cur ->
            cur.copy(
                mode = activeModeOverride ?: cur.mode,
                warpPhase = warpPhase,
                awgConnected = awgConnected,
                masqueStatus = masqueStatus,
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
    ): TunWarpConfigPayload {
        val rustModeCode = when (mode) {
            TunnelRoutingMode.HYBRID_WARP_SPLIT -> 1
            TunnelRoutingMode.FULL_WARP_AWG -> 2
            TunnelRoutingMode.DPI_ONLY, TunnelRoutingMode.FULL_WARP_MASQUE -> 0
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
                jc = customProfile.jc,
                jmin = customProfile.jmin,
                jmax = customProfile.jmax,
                h1 = customProfile.h1,
                h2 = customProfile.h2,
                h3 = customProfile.h3,
                h4 = customProfile.h4,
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
        val res = VelaNative.enrollWarpAwgIdentity(Build.MODEL ?: "Android") ?: return null
        if (!res.ok || res.privateKey.isBlank()) {
            val err = res.error ?: "AWG enroll failed"
            VelaNative.appendHostLog("awg", "enrollAwgLocked failed: $err")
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
            VelaNative.appendHostLog("masque", "libmasquevpn.so failed to load")
            return null
        }
        val raw = runCatching { MasqueNativeEngine.nativeRegisterFree(Build.MODEL ?: "Android") }.getOrNull()
        if (raw.isNullOrBlank()) {
            VelaNative.appendHostLog("masque", "nativeRegisterFree returned empty")
            return null
        }
        val (ok, err) = parseAndSaveMasqueEnvelope(appCtx, raw)
        if (!ok) {
            VelaNative.appendHostLog("masque", "nativeRegisterFree rejected: ${err ?: "unknown"}")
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
            val err = obj.get("error")?.let { runCatching { it.asString }.getOrNull() }
                ?.takeIf { it.isNotBlank() } ?: "MASQUE enroll failed"
            _state.update { it.copy(lastError = err) }
            false to err
        }.getOrElse { false to it.message }
    }
}
