package app.velamirel.client.ui

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DEFAULT
import android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DISABLED
import android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_ENABLED
import android.content.pm.PackageManager.DONT_KILL_APP
import android.content.pm.ShortcutInfo
import android.content.pm.ShortcutManager
import android.graphics.drawable.Icon
import android.os.Build
import android.os.PersistableBundle
import android.util.Log
import androidx.annotation.RequiresApi
import androidx.compose.runtime.mutableStateOf
import app.velamirel.client.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

private const val HOME_SHORTCUT_ID = "vela_home"
private const val CLASSIC_KEY = "classic"
private val launcherIconMutex = Mutex()

/** Theme selection must never disable the component held by the user's launcher. */
internal class VelaAppearance(context: Context) {
    private val preferences = context.getSharedPreferences("vela_appearance", Context.MODE_PRIVATE)
    private val choice = mutableStateOf(preferences.getBoolean(CLASSIC_KEY, false))
    val classic: Boolean get() = choice.value

    fun setClassic(enabled: Boolean) {
        preferences.edit().putBoolean(CLASSIC_KEY, enabled).apply()
        choice.value = enabled
    }
}

internal enum class HomeShortcutState { UNAVAILABLE, AVAILABLE, PINNED }

@RequiresApi(26)
private fun ShortcutManager.homeShortcut() = pinnedShortcuts.firstOrNull { it.id == HOME_SHORTCUT_ID }

@RequiresApi(26)
internal fun buildHomeShortcut(context: Context, classic: Boolean): ShortcutInfo {
    val launch = requireNotNull(context.packageManager.getLaunchIntentForPackage(context.packageName))
    val icon = if (classic) R.mipmap.ic_classic_launcher else R.mipmap.ic_launcher
    return ShortcutInfo.Builder(context, HOME_SHORTCUT_ID)
        .setShortLabel(context.getString(R.string.app_name))
        .setIntent(Intent(context, MainActivity::class.java).apply {
            action = Intent.ACTION_MAIN
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED
        })
        .setActivity(requireNotNull(launch.component))
        .setIcon(Icon.createWithResource(context, icon))
        .setExtras(PersistableBundle().apply { putBoolean(CLASSIC_KEY, classic) })
        .build()
}

internal suspend fun homeShortcutState(context: Context): HomeShortcutState = withContext(Dispatchers.IO) {
    if (Build.VERSION.SDK_INT < 26) return@withContext HomeShortcutState.UNAVAILABLE
    try {
        val manager = context.getSystemService(ShortcutManager::class.java)
        when {
            manager == null -> HomeShortcutState.UNAVAILABLE
            manager.homeShortcut() != null -> HomeShortcutState.PINNED
            manager.isRequestPinShortcutSupported -> HomeShortcutState.AVAILABLE
            else -> HomeShortcutState.UNAVAILABLE
        }
    } catch (_: RuntimeException) {
        HomeShortcutState.UNAVAILABLE
    }
}

// Only a user gesture can request a new item. Acceptance belongs to the launcher.
internal suspend fun requestHomeShortcut(context: Context, classic: Boolean): Boolean = withContext(Dispatchers.IO) {
    if (Build.VERSION.SDK_INT < 26) return@withContext false
    launcherIconMutex.withLock {
        try {
            val manager = context.getSystemService(ShortcutManager::class.java) ?: return@withLock false
            manager.homeShortcut() == null && manager.isRequestPinShortcutSupported &&
                manager.requestPinShortcut(buildHomeShortcut(context, classic), null)
        } catch (_: RuntimeException) {
            false
        }
    }
}

/**
 * A launcher can remove ordinary workspace icons when their component is disabled.
 * Keep either CHG-218 alias intact. Only update the opted-in shortcut by stable ID.
 */
internal suspend fun updatePinnedHomeIcon(context: Context, classic: Boolean): Boolean =
    withContext(Dispatchers.IO) {
        if (Build.VERSION.SDK_INT < 26) return@withContext false
        launcherIconMutex.withLock {
            try {
                val manager = context.getSystemService(ShortcutManager::class.java) ?: return@withLock false
                val pinned = manager.homeShortcut() ?: return@withLock false
                val extras = pinned.extras
                if (extras != null && extras.containsKey(CLASSIC_KEY) && extras.getBoolean(CLASSIC_KEY) == classic) {
                    return@withLock true
                }
                manager.updateShortcuts(listOf(buildHomeShortcut(context, classic)))
            } catch (error: RuntimeException) {
                Log.w("VelaLauncherIcon", "Could not update home shortcut", error)
                false
            }
        }
    }

/** Null lets the user finish an interrupted pre-33 switch by explicitly choosing either icon. */
internal fun currentLauncherClassic(context: Context): Boolean? {
    val pkg = context.packageName
    fun enabled(name: String, default: Boolean) = when (
        context.packageManager.getComponentEnabledSetting(ComponentName(pkg, "$pkg.ui.$name"))
    ) {
        COMPONENT_ENABLED_STATE_DEFAULT -> default
        COMPONENT_ENABLED_STATE_ENABLED -> true
        else -> false
    }
    val classic = enabled("VelaClassicLauncher", false)
    return classic.takeIf { it != enabled("VelaLauncher", true) }
}

// Only called from the explicit launcher confirmation. Never reconcile this with the theme.
internal suspend fun changeLauncherIcon(context: Context, classic: Boolean): Boolean =
    withContext(Dispatchers.IO) {
        launcherIconMutex.withLock {
            try {
                context.packageManager.switchLauncher(context.packageName, classic)
            } catch (error: RuntimeException) {
                Log.w("VelaLauncherIcon", "Could not switch launcher icon", error)
                false
            }
        }
    }

private fun PackageManager.switchLauncher(packageName: String, classic: Boolean): Boolean {
    val modernIcon = ComponentName(packageName, "$packageName.ui.VelaLauncher")
    val classicIcon = ComponentName(packageName, "$packageName.ui.VelaClassicLauncher")
    val show = if (classic) classicIcon else modernIcon
    val hide = if (classic) modernIcon else classicIcon
    // Returning to the modern icon restores both manifest defaults.
    val showState = if (classic) COMPONENT_ENABLED_STATE_ENABLED else COMPONENT_ENABLED_STATE_DEFAULT
    val hideState = if (classic) COMPONENT_ENABLED_STATE_DISABLED else COMPONENT_ENABLED_STATE_DEFAULT
    fun matches() = getComponentEnabledSetting(show) == showState &&
        getComponentEnabledSetting(hide) == hideState

    if (matches()) return true
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        setComponentEnabledSettings(
            listOf(
                PackageManager.ComponentEnabledSetting(show, showState, DONT_KILL_APP),
                PackageManager.ComponentEnabledSetting(hide, hideState, DONT_KILL_APP),
            ),
        )
    } else {
        // Older Android has no batch update. Never hide the only working entry.
        val previous = getComponentEnabledSetting(show)
        setComponentEnabledSetting(show, showState, DONT_KILL_APP)
        if (getComponentEnabledSetting(show) != showState) return false
        try {
            setComponentEnabledSetting(hide, hideState, DONT_KILL_APP)
        } finally {
            // Undo the first change only if the previous entry is still available.
            val oldState = getComponentEnabledSetting(hide)
            if (oldState == COMPONENT_ENABLED_STATE_ENABLED ||
                (oldState == COMPONENT_ENABLED_STATE_DEFAULT && hide == modernIcon)
            ) {
                setComponentEnabledSetting(show, previous, DONT_KILL_APP)
            }
        }
    }
    return matches()
}
