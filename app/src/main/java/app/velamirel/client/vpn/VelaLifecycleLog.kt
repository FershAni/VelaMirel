package app.velamirel.client.vpn

import android.app.ActivityManager
import android.app.Application
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import app.velamirel.client.core.VelaNative

/** Records only Android's structured exit reason. System descriptions and traces can contain private data. */
internal object VelaLifecycleLog {
    const val EXTRA_START_SOURCE = "app.velamirel.client.extra.START_SOURCE"

    fun recovery(component: String, source: String, result: String) {
        VelaNative.appendHostLog("lifecycle", "recovery component=$component source=$source result=$result")
    }

    fun stop(component: String, reason: String) {
        VelaNative.appendHostLog("lifecycle", "stop component=$component reason=$reason")
    }

    /** Call on an IO dispatcher after initializing the log sink. */
    @Synchronized
    fun recordPreviousExit(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        val manager = context.getSystemService(ActivityManager::class.java) ?: return
        val exit = runCatching {
            manager.getHistoricalProcessExitReasons(context.packageName, 0, 5)
                .firstOrNull { it.processName == Application.getProcessName() }
        }.onFailure {
            VelaNative.appendHostLog("lifecycle", "previous_process_exit result=unavailable error=${it.javaClass.simpleName}")
        }.getOrNull() ?: return
        val prefs = context.getSharedPreferences("vela_lifecycle_diagnostics", Context.MODE_PRIVATE)
        val key = "${exit.timestamp}:${exit.pid}"
        if (prefs.getString("last_exit", null) == key) return
        val reason = when (exit.reason) {
            ApplicationExitInfo.REASON_LOW_MEMORY -> "low_memory"
            ApplicationExitInfo.REASON_CRASH -> "crash"
            ApplicationExitInfo.REASON_CRASH_NATIVE -> "native_crash"
            ApplicationExitInfo.REASON_ANR -> "anr"
            ApplicationExitInfo.REASON_FREEZER -> "freezer"
            ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> "excessive_resource_usage"
            ApplicationExitInfo.REASON_SIGNALED -> "signaled"
            ApplicationExitInfo.REASON_USER_REQUESTED -> "user_requested"
            ApplicationExitInfo.REASON_PERMISSION_CHANGE -> "permission_change"
            ApplicationExitInfo.REASON_PACKAGE_UPDATED -> "package_updated"
            else -> "other"
        }
        VelaNative.appendHostLog(
            "lifecycle",
            "previous_process_exit reason=$reason code=${exit.reason} timestamp_ms=${exit.timestamp}",
        )
        prefs.edit().putString("last_exit", key).apply()
    }
}
