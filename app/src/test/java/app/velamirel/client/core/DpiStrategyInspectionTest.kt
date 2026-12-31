package app.velamirel.client.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DpiStrategyInspectionTest {
    @Test
    fun nativeSeparatesInactiveFlagsAndRemovedHttpModifiers() {
        val report = requireNotNull(VelaNative.parseDpiStrategyInspection(
            """
            {
                "groups":2,"accepted":["-s1","-Me"],"effective":[[],[]],
                "inactive":["-a1","--quic-rand"],
                "httpReplacements":[{"group":2,"option":"-Me","removed":["hostcase","domcase"]}],
                "warnings":[],"error":null
            }
            """.trimIndent()
        ))
        assertTrue(report.canApply)
        assertEquals(listOf("-a1", "--quic-rand"), report.inactive)
        assertEquals(
            listOf(VelaNative.HttpModReplacement(2, "-Me", listOf("hostcase", "domcase"))),
            report.httpReplacements,
        )
    }
    @Test
    fun nativeWarningsAreVisibleAndOnlyValidGroupsEnableApply() {
        val mixed = requireNotNull(VelaNative.parseDpiStrategyInspection(
            """{"groups":1,"accepted":["-s1"],"effective":[["rcvbuf_init = 256"]],"warnings":["unknown option"],"error":null}"""
        ))
        assertTrue(mixed.canApply)
        assertEquals(listOf("-s1"), mixed.accepted)
        assertEquals(listOf(listOf("rcvbuf_init = 256")), mixed.effective)
        assertEquals(listOf("unknown option"), mixed.warnings)

        val rejected = requireNotNull(VelaNative.parseDpiStrategyInspection(
            """{"groups":0,"accepted":[],"warnings":["invalid buffer"],"error":"no actions"}"""
        ))
        assertFalse(rejected.canApply)
        assertEquals("no actions", rejected.error)
        assertNull(VelaNative.parseDpiStrategyInspection(""))
    }
}
