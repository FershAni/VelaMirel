package app.velamirel.client.ui.mirrly

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.Build
import android.view.Surface
import android.view.WindowManager
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.atan2
import kotlin.math.max

data class DeviceTilt(
    val rollDeg: Float = 0f,
    val pitchNorm: Float = 0f,
)

object DeviceTiltMath {
    const val MAX_ROLL_DEG = 18f

    fun computeTilt(gx: Float, gy: Float, displayRotation: Int): DeviceTilt {
        if (!gx.isFinite() || !gy.isFinite()) return DeviceTilt()
        val (screenX, screenY) = when (displayRotation) {
            Surface.ROTATION_90 -> -gy to gx
            Surface.ROTATION_180 -> -gx to -gy
            Surface.ROTATION_270 -> gy to -gx
            else -> gx to gy
        }
        val rollRad = atan2(screenX, max(abs(screenY), 3.5f))
        val rollDeg = (rollRad * (180f / PI.toFloat())).coerceIn(-MAX_ROLL_DEG, MAX_ROLL_DEG)
        val pitchNorm = ((screenY - 7.0f) / 4.5f).coerceIn(-1f, 1f)
        return DeviceTilt(
            rollDeg = rollDeg,
            pitchNorm = pitchNorm,
        )
    }
}

@Composable
fun rememberDeviceTilt(animationsEnabled: Boolean): State<DeviceTilt> {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val tiltState = remember { mutableStateOf(DeviceTilt()) }
    var isResumed by remember { mutableStateOf(true) }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP -> isResumed = false
                Lifecycle.Event.ON_RESUME, Lifecycle.Event.ON_START -> isResumed = true
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    DisposableEffect(context, isResumed, animationsEnabled) {
        if (!isResumed || !animationsEnabled) {
            tiltState.value = DeviceTilt()
            return@DisposableEffect onDispose { }
        }
        val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        val sensor = sensorManager?.getDefaultSensor(Sensor.TYPE_GRAVITY)
            ?: sensorManager?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
        if (sensorManager == null || sensor == null) {
            tiltState.value = DeviceTilt()
            return@DisposableEffect onDispose { }
        }

        val listener = object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) {
                if (event.values.size < 2) return
                val rotation = readDisplayRotation(context)
                tiltState.value = DeviceTiltMath.computeTilt(
                    gx = event.values[0],
                    gy = event.values[1],
                    displayRotation = rotation,
                )
            }

            override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) = Unit
        }
        val registered = runCatching {
            sensorManager.registerListener(listener, sensor, SensorManager.SENSOR_DELAY_GAME)
        }.getOrDefault(false)
        if (!registered) {
            tiltState.value = DeviceTilt()
        }
        onDispose {
            runCatching { sensorManager.unregisterListener(listener) }
        }
    }

    return tiltState
}

private fun readDisplayRotation(context: Context): Int = runCatching {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        context.display?.rotation ?: Surface.ROTATION_0
    } else {
        @Suppress("DEPRECATION")
        val wm = context.getSystemService(Context.WINDOW_SERVICE) as? WindowManager
        @Suppress("DEPRECATION")
        wm?.defaultDisplay?.rotation ?: Surface.ROTATION_0
    }
}.getOrDefault(Surface.ROTATION_0)
