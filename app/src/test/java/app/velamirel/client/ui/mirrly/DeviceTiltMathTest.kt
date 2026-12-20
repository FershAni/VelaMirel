package app.velamirel.client.ui.mirrly

import android.view.Surface
import app.velamirel.client.ui.VelaAccentPreset
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceTiltMathTest {

    @Test
    fun uprightPortraitReturnsZeroRollAndClampedPitch() {
        val tilt = DeviceTiltMath.computeTilt(gx = 0f, gy = 7.0f, displayRotation = Surface.ROTATION_0)
        assertEquals(0f, tilt.rollDeg, 0.01f)
        assertEquals(0f, tilt.pitchNorm, 0.01f)
    }

    @Test
    fun leftAndRightTiltRespectSignsAndClampToMaxRoll() {
        val tiltLeft = DeviceTiltMath.computeTilt(gx = 2.0f, gy = 9.0f, displayRotation = Surface.ROTATION_0)
        assertTrue("Expected positive roll when tilting left edge down", tiltLeft.rollDeg > 0f)

        val tiltRight = DeviceTiltMath.computeTilt(gx = -2.0f, gy = 9.0f, displayRotation = Surface.ROTATION_0)
        assertTrue("Expected negative roll when tilting right edge down", tiltRight.rollDeg < 0f)
        assertEquals(-tiltLeft.rollDeg, tiltRight.rollDeg, 0.01f)

        val extremeLeft = DeviceTiltMath.computeTilt(gx = 9.8f, gy = 0.0f, displayRotation = Surface.ROTATION_0)
        assertEquals(DeviceTiltMath.MAX_ROLL_DEG, extremeLeft.rollDeg, 0.01f)

        val extremeRight = DeviceTiltMath.computeTilt(gx = -9.8f, gy = 0.0f, displayRotation = Surface.ROTATION_0)
        assertEquals(-DeviceTiltMath.MAX_ROLL_DEG, extremeRight.rollDeg, 0.01f)
    }

    @Test
    fun displayRotationRemapsAxesOrthonormally() {
        // Landscape ROTATION_90 upright: portrait +X points up (gx=+9.8, gy=0) -> roll=0
        val rot90 = DeviceTiltMath.computeTilt(gx = 9.8f, gy = 0f, displayRotation = Surface.ROTATION_90)
        assertEquals(0f, rot90.rollDeg, 0.01f)

        // Landscape ROTATION_90 tilted left edge down (earpiece down => gy < 0 => screenX > 0)
        val rot90Left = DeviceTiltMath.computeTilt(gx = 9.0f, gy = -2.0f, displayRotation = Surface.ROTATION_90)
        assertTrue(rot90Left.rollDeg > 0f)

        // Upside-down ROTATION_180 upright: gy=-9.8 -> roll=0
        val rot180 = DeviceTiltMath.computeTilt(gx = 0f, gy = -9.8f, displayRotation = Surface.ROTATION_180)
        assertEquals(0f, rot180.rollDeg, 0.01f)

        // Landscape ROTATION_270 upright: gx=-9.8 -> roll=0
        val rot270 = DeviceTiltMath.computeTilt(gx = -9.8f, gy = 0f, displayRotation = Surface.ROTATION_270)
        assertEquals(0f, rot270.rollDeg, 0.01f)
    }

    @Test
    fun nonFiniteInputsFallbackToZeroTilt() {
        val nanTilt = DeviceTiltMath.computeTilt(Float.NaN, 9.8f, Surface.ROTATION_0)
        assertEquals(0f, nanTilt.rollDeg, 0f)
        assertEquals(0f, nanTilt.pitchNorm, 0f)

        val infTilt = DeviceTiltMath.computeTilt(1.0f, Float.POSITIVE_INFINITY, Surface.ROTATION_0)
        assertEquals(0f, infTilt.rollDeg, 0f)
        assertEquals(0f, infTilt.pitchNorm, 0f)
    }

    @Test
    fun cyanPrismGlowIsCoolBlueNotGreenish() {
        val glow = VelaAccentPreset.CYAN_PRISM.glowArgb
        val green = (glow shr 8) and 0xFF
        val blue = glow and 0xFF
        assertTrue("Expected CYAN_PRISM.glowArgb blue ($blue) >= green ($green)", blue >= green)
    }
}
