package app.velamirel.xraylab

import org.junit.Assert.*
import org.junit.Test

class ManualServerKeysTest {
    @Test fun reorderAndRemovalKeepOpaqueDistinctKeysForSurvivors() {
        val keys = ManualServerKeys<String>()
        val first = "Aa"
        val second = "BB"
        assertEquals(first.hashCode(), second.hashCode())
        keys.replace(listOf(first, second))
        val firstId = keys[first]
        val secondId = keys[second]
        assertNotEquals(firstId, secondId)
        keys.replace(listOf(second, first, "new"))
        assertEquals(firstId, keys[first])
        assertEquals(secondId, keys[second])
        keys.replace(listOf(second))
        keys.replace(listOf(first, second))
        assertEquals(secondId, keys[second])
        assertNotEquals(firstId, keys[first])
    }
}
