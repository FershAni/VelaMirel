package app.velamirel.client.vpn

import android.Manifest
import android.annotation.SuppressLint
import android.app.ActivityManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import java.util.Locale

enum class OemFamily {
    XIAOMI_HYPEROS,
    SAMSUNG_ONEUI,
    HUAWEI_HONOR,
    OPPO_REALME_ONEPLUS,
    VIVO_IQOO,
    TRANSSION,
    ASUS,
    MEIZU,
    GENERIC,
}

data class OemSurvivalProfile(
    val family: OemFamily,
    val displayName: String,
    val aggressiveBgKiller: Boolean,
)

/** Android reports three independent checks. The firmware review is a user note only. */
data class BackgroundAccess(
    val restricted: Boolean? = null,
    val restrictionUnavailable: Boolean = false,
    val batteryReviewed: Boolean = false,
    val confirmingBattery: Boolean = false,
    val batteryUnavailable: Boolean = false,
    val notificationsUnavailable: Boolean = false,
    val batteryChanged: Boolean = false,
    val notificationsChanged: Boolean = false,
    val backgroundChanged: Boolean = false,
)

internal data class AndroidChecks(
    val notifications: Boolean?,
    val battery: Boolean?,
    val restricted: Boolean?,
    val confirmingBattery: Boolean = false,
) {
    // A positive reading immediately after a HyperOS launch can disappear without a settings change.
    fun duringConfirmation(hyperOs: Boolean, confirmed: Boolean): AndroidChecks =
        copy(confirmingBattery = hyperOs && battery == true && !confirmed)

    // Only positive observations survive a restart. They explain changes but never grant access.
    fun observedFlags(): Int =
        (if (notifications == true) NOTIFICATIONS else 0) or
            (if (battery == true && !confirmingBattery) BATTERY else 0) or
            (if (restricted == false) BACKGROUND else 0)

    fun access(previous: Int, batteryReviewed: Boolean) = BackgroundAccess(
        restricted = restricted,
        batteryReviewed = batteryReviewed,
        confirmingBattery = confirmingBattery,
        batteryUnavailable = battery == null,
        notificationsUnavailable = notifications == null,
        batteryChanged = battery == false && previous and BATTERY != 0,
        notificationsChanged = notifications == false && previous and NOTIFICATIONS != 0,
        backgroundChanged = restricted == true && previous and BACKGROUND != 0,
    )

    private companion object {
        const val NOTIFICATIONS = 1
        // Keep the original single-sample bit (2) out of confirmed history.
        const val BATTERY = 8
        const val BACKGROUND = 4
    }
}

/**
 * OEM battery/autostart survival helper for aggressive Android skins
 * (HyperOS/MIUI, One UI, EMUI/MagicOS, ColorOS/RealmeUI/OxygenOS, OriginOS/Funtouch, HiOS/XOS, ZenUI, Flyme).
 */
object OemBackgroundHelper {

    fun classifyOem(manufacturer: String?, brand: String?): OemSurvivalProfile {
        val hay = "${manufacturer.orEmpty()} ${brand.orEmpty()}".lowercase(Locale.ROOT)
        return when {
            "xiaomi" in hay || "redmi" in hay || "poco" in hay -> OemSurvivalProfile(
                family = OemFamily.XIAOMI_HYPEROS,
                displayName = "Xiaomi / HyperOS",
                aggressiveBgKiller = true,
            )
            "samsung" in hay -> OemSurvivalProfile(
                family = OemFamily.SAMSUNG_ONEUI,
                displayName = "Samsung One UI",
                aggressiveBgKiller = true,
            )
            "huawei" in hay || "honor" in hay -> OemSurvivalProfile(
                family = OemFamily.HUAWEI_HONOR,
                displayName = "Huawei / Honor",
                aggressiveBgKiller = true,
            )
            "oppo" in hay || "realme" in hay || "oneplus" in hay -> OemSurvivalProfile(
                family = OemFamily.OPPO_REALME_ONEPLUS,
                displayName = "OPPO / Realme / OnePlus",
                aggressiveBgKiller = true,
            )
            "vivo" in hay || "iqoo" in hay -> OemSurvivalProfile(
                family = OemFamily.VIVO_IQOO,
                displayName = "Vivo / iQOO",
                aggressiveBgKiller = true,
            )
            "tecno" in hay || "infinix" in hay || "itel" in hay || "transsion" in hay -> OemSurvivalProfile(
                family = OemFamily.TRANSSION,
                displayName = "Tecno / Infinix",
                aggressiveBgKiller = true,
            )
            "asus" in hay -> OemSurvivalProfile(
                family = OemFamily.ASUS,
                displayName = "ASUS",
                aggressiveBgKiller = true,
            )
            "meizu" in hay -> OemSurvivalProfile(
                family = OemFamily.MEIZU,
                displayName = "Meizu Flyme",
                aggressiveBgKiller = true,
            )
            else -> OemSurvivalProfile(
                family = OemFamily.GENERIC,
                displayName = "Android",
                aggressiveBgKiller = false,
            )
        }
    }

    private const val PREFS_NAME = "vela_oem_bg_prefs"
    private const val KEY_BATTERY_BANNER_ACK = "battery_banner_ack_v1"
    private const val KEY_ONBOARDING_COMPLETED = "onboarding_permissions_completed_v1"
    private const val KEY_AUTOSTART_REVIEWED = "autostart_reviewed_v1"
    private const val KEY_BATTERY_REVIEWED = "oem_battery_reviewed_v1"
    private const val KEY_OBSERVED = "android_observed_v1"

    fun currentProfile(): OemSurvivalProfile = classifyOem(Build.MANUFACTURER, Build.BRAND)

    internal fun notificationRuntimeGranted(context: Context): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED

    fun isNotificationPermissionGranted(context: Context): Boolean =
        notificationRuntimeGranted(context) && NotificationManagerCompat.from(context).areNotificationsEnabled()

    internal fun readChecks(context: Context) = AndroidChecks(
        notifications = runCatching { isNotificationPermissionGranted(context) }.getOrNull(),
        battery = batteryExemption(context),
        restricted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { context.getSystemService(ActivityManager::class.java)?.isBackgroundRestricted }.getOrNull()
        } else null,
    )

    internal fun recordChecks(context: Context, checks: AndroidChecks): BackgroundAccess {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val previous = prefs.getInt(KEY_OBSERVED, 0)
        val observed = previous or checks.observedFlags()
        if (observed != previous) prefs.edit().putInt(KEY_OBSERVED, observed).apply()
        return checks.access(previous, prefs.getBoolean(KEY_BATTERY_REVIEWED, false)).copy(
            restrictionUnavailable = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && checks.restricted == null,
        )
    }

    internal fun setBatteryReviewed(context: Context, reviewed: Boolean) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_BATTERY_REVIEWED, reviewed).apply()
    }

    fun openNotificationSettings(context: Context): Boolean {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (tryStart(context, intent)) return true
        }
        return openAppDetails(context)
    }

    fun isOnboardingCompleted(context: Context): Boolean {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getBoolean(KEY_ONBOARDING_COMPLETED, false)
    }

    fun markOnboardingCompleted(context: Context) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putBoolean(KEY_ONBOARDING_COMPLETED, true).apply()
    }

    fun isAutostartReviewed(context: Context): Boolean =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_AUTOSTART_REVIEWED, false)

    fun setAutostartReviewed(context: Context, reviewed: Boolean) {
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_AUTOSTART_REVIEWED, reviewed).apply()
    }

    fun shouldShowPermissionsOnboarding(
        onboardingCompleted: Boolean,
        notificationsGranted: Boolean,
        batteryUnrestricted: Boolean,
        needsAutostartReview: Boolean = false,
        backgroundRestricted: Boolean = false,
    ): Boolean = !onboardingCompleted &&
        (backgroundRestricted || needsAutostartReview || !areSystemPermissionsReady(notificationsGranted, batteryUnrestricted))

    fun areSystemPermissionsReady(notificationsGranted: Boolean, batteryUnrestricted: Boolean): Boolean =
        notificationsGranted && batteryUnrestricted

    fun isIgnoringBatteryOptimizations(context: Context): Boolean = batteryExemption(context) == true

    private fun batteryExemption(context: Context): Boolean? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return true
        return runCatching {
            context.applicationContext.getSystemService(PowerManager::class.java)
                ?.isIgnoringBatteryOptimizations(context.packageName)
        }.getOrNull()
    }

    fun isBannerAcknowledged(context: Context): Boolean {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getBoolean(KEY_BATTERY_BANNER_ACK, false)
    }

    fun acknowledgeBatteryBanner(context: Context) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putBoolean(KEY_BATTERY_BANNER_ACK, true).apply()
    }

    fun resetBatteryBannerAcknowledgement(context: Context) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putBoolean(KEY_BATTERY_BANNER_ACK, false).apply()
    }

    fun shouldShowBatteryBanner(
        ignoringBatteryOptimizations: Boolean,
        bannerAcknowledged: Boolean,
        anyEngineRunning: Boolean,
    ): Boolean = !ignoringBatteryOptimizations && !bannerAcknowledged && anyEngineRunning

    @SuppressLint("BatteryLife")
    fun requestIgnoreBatteryOptimizations(context: Context) {
        val pkg = context.packageName
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && !isIgnoringBatteryOptimizations(context)) {
            val directIntent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:$pkg")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (tryStart(context, directIntent)) return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            val listIntent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (tryStart(context, listIntent)) return
        }
        openAppDetails(context)
    }

    fun openOemBackgroundSettings(context: Context): Boolean {
        val profile = currentProfile()
        val pkg = context.packageName
        val candidates = buildOemIntents(profile.family, pkg)
        val pm = context.packageManager
        for (intent in candidates) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val resolved = runCatching { intent.resolveActivity(pm) != null }.getOrDefault(false)
            if (resolved && tryStart(context, intent)) {
                return true
            }
        }
        return openAppDetails(context)
    }

    fun openOemAutostartSettings(context: Context): Boolean {
        val profile = currentProfile()
        val pkg = context.packageName
        val candidates = buildOemAutostartIntents(profile.family, pkg)
        val pm = context.packageManager
        for (intent in candidates) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val resolved = runCatching { intent.resolveActivity(pm) != null }.getOrDefault(false)
            if (resolved && tryStart(context, intent)) {
                return true
            }
        }
        return openAppDetails(context)
    }

    internal fun buildOemAutostartIntents(family: OemFamily, pkg: String): List<Intent> =
        if (family == OemFamily.XIAOMI_HYPEROS) {
            // If this menu is absent, fall back to app details, not the unrelated battery menu.
            autostartComponentTargets(family).map { (owner, activity) ->
                Intent().setComponent(ComponentName(owner, activity))
            }
        } else {
            buildOemIntents(family, pkg)
        }

    internal fun autostartComponentTargets(family: OemFamily): List<Pair<String, String>> = when (family) {
        OemFamily.XIAOMI_HYPEROS -> listOf(
            "com.miui.securitycenter" to "com.miui.permcenter.autostart.AutoStartManagementActivity",
        )
        OemFamily.SAMSUNG_ONEUI -> listOf(
            "com.samsung.android.lool" to "com.samsung.android.sm.battery.ui.BatteryActivity",
            "com.samsung.android.lool" to "com.samsung.android.sm.ui.battery.BatteryActivity",
            "com.samsung.android.sm" to "com.samsung.android.sm.ui.battery.BatteryActivity",
        )
        OemFamily.HUAWEI_HONOR -> listOf(
            "com.huawei.systemmanager" to "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity",
            "com.huawei.systemmanager" to "com.huawei.systemmanager.optimize.process.ProtectActivity",
            "com.huawei.systemmanager" to "com.huawei.systemmanager.appcontrol.activity.StartupAppControlActivity",
        )
        OemFamily.OPPO_REALME_ONEPLUS -> listOf(
            "com.coloros.safecenter" to "com.coloros.safecenter.permission.startup.StartupAppListActivity",
            "com.coloros.safecenter" to "com.coloros.safecenter.startupapp.StartupAppListActivity",
            "com.oplus.battery" to "com.oplus.powermanager.fuelgaue.PowerUsageModelActivity",
            "com.oneplus.security" to "com.oneplus.security.chainlaunch.view.ChainLaunchAppListActivity",
            "com.oppo.safe" to "com.oppo.safe.permission.startup.StartupAppListActivity",
        )
        OemFamily.VIVO_IQOO -> listOf(
            "com.iqoo.secure" to "com.iqoo.secure.ui.phoneoptimize.AddWhiteListActivity",
            "com.iqoo.secure" to "com.iqoo.secure.ui.phoneoptimize.BgStartUpManager",
            "com.vivo.permissionmanager" to "com.vivo.permissionmanager.activity.BgStartUpManagerActivity",
        )
        OemFamily.TRANSSION -> listOf(
            "com.transsion.phonemaster" to "com.cyin.himgr.autostart.AutoStartActivity",
            "com.itel.autobootmanager" to "com.itel.autobootmanager.activity.AutoBootMgrActivity",
        )
        OemFamily.ASUS -> listOf(
            "com.asus.mobilemanager" to "com.asus.mobilemanager.autostart.AutoStartActivity",
            "com.asus.mobilemanager" to "com.asus.mobilemanager.powersaver.PowerSaverSettings",
        )
        OemFamily.MEIZU -> listOf(
            "com.meizu.safe" to "com.meizu.safe.security.SHOW_APPSEC",
        )
        OemFamily.GENERIC -> emptyList()
    }

    internal fun buildOemIntents(family: OemFamily, pkg: String): List<Intent> = when (family) {
        OemFamily.XIAOMI_HYPEROS -> listOf(
            Intent().apply {
                component = ComponentName(
                    "com.miui.powerkeeper",
                    "com.miui.powerkeeper.ui.HiddenAppsConfigActivity",
                )
                putExtra("package_name", pkg)
                putExtra("package_label", "VelaMirel")
            },
        )
        OemFamily.SAMSUNG_ONEUI -> listOf(
            Intent().apply {
                component = ComponentName(
                    "com.samsung.android.lool",
                    "com.samsung.android.sm.battery.ui.BatteryActivity",
                )
            },
            Intent().apply {
                component = ComponentName(
                    "com.samsung.android.lool",
                    "com.samsung.android.sm.ui.battery.BatteryActivity",
                )
            },
            Intent().apply {
                component = ComponentName(
                    "com.samsung.android.sm",
                    "com.samsung.android.sm.ui.battery.BatteryActivity",
                )
            },
        )
        OemFamily.HUAWEI_HONOR -> listOf(
            Intent().apply {
                component = ComponentName(
                    "com.huawei.systemmanager",
                    "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity",
                )
            },
            Intent().apply {
                component = ComponentName(
                    "com.huawei.systemmanager",
                    "com.huawei.systemmanager.optimize.process.ProtectActivity",
                )
            },
            Intent().apply {
                component = ComponentName(
                    "com.huawei.systemmanager",
                    "com.huawei.systemmanager.appcontrol.activity.StartupAppControlActivity",
                )
            },
        )
        OemFamily.OPPO_REALME_ONEPLUS -> listOf(
            Intent().apply {
                component = ComponentName(
                    "com.coloros.safecenter",
                    "com.coloros.safecenter.permission.startup.StartupAppListActivity",
                )
            },
            Intent().apply {
                component = ComponentName(
                    "com.coloros.safecenter",
                    "com.coloros.safecenter.startupapp.StartupAppListActivity",
                )
            },
            Intent().apply {
                component = ComponentName(
                    "com.oplus.battery",
                    "com.oplus.powermanager.fuelgaue.PowerUsageModelActivity",
                )
            },
            Intent().apply {
                component = ComponentName(
                    "com.oneplus.security",
                    "com.oneplus.security.chainlaunch.view.ChainLaunchAppListActivity",
                )
            },
            Intent().apply {
                component = ComponentName(
                    "com.oppo.safe",
                    "com.oppo.safe.permission.startup.StartupAppListActivity",
                )
            },
        )
        OemFamily.VIVO_IQOO -> listOf(
            Intent().apply {
                component = ComponentName(
                    "com.iqoo.secure",
                    "com.iqoo.secure.ui.phoneoptimize.AddWhiteListActivity",
                )
            },
            Intent().apply {
                component = ComponentName(
                    "com.iqoo.secure",
                    "com.iqoo.secure.ui.phoneoptimize.BgStartUpManager",
                )
            },
            Intent().apply {
                component = ComponentName(
                    "com.vivo.permissionmanager",
                    "com.vivo.permissionmanager.activity.BgStartUpManagerActivity",
                )
            },
        )
        OemFamily.TRANSSION -> listOf(
            Intent().apply {
                component = ComponentName(
                    "com.transsion.phonemaster",
                    "com.cyin.himgr.autostart.AutoStartActivity",
                )
            },
            Intent().apply {
                component = ComponentName(
                    "com.itel.autobootmanager",
                    "com.itel.autobootmanager.activity.AutoBootMgrActivity",
                )
            },
        )
        OemFamily.ASUS -> listOf(
            Intent().apply {
                component = ComponentName(
                    "com.asus.mobilemanager",
                    "com.asus.mobilemanager.autostart.AutoStartActivity",
                )
            },
            Intent().apply {
                component = ComponentName(
                    "com.asus.mobilemanager",
                    "com.asus.mobilemanager.powersaver.PowerSaverSettings",
                )
            },
        )
        OemFamily.MEIZU -> listOf(
            Intent("com.meizu.safe.security.SHOW_APPSEC").apply {
                addCategory(Intent.CATEGORY_DEFAULT)
                putExtra("packageName", pkg)
            },
        )
        OemFamily.GENERIC -> emptyList()
    }

    internal fun openAppDetails(context: Context): Boolean = tryStart(
        context,
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", context.packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        },
    )

    private fun tryStart(context: Context, intent: Intent): Boolean =
        runCatching {
            context.startActivity(intent)
            true
        }.getOrDefault(false)
}
