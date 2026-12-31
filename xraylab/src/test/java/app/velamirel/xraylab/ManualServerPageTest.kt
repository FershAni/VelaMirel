package app.velamirel.xraylab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ManualServerPageTest {
    @Test fun allTenThousandEntriesAppearOnceInOrder() {
        val entries = (0 until 10_000).toList()

        val visited = (0 until 100).flatMap { index ->
            val page = manualServerPage(entries, index)
            assertEquals(100, page.pageCount)
            assertEquals(10_000, page.total)
            assertEquals(index, page.pageIndex)
            assertEquals(index * 100, page.startIndex)
            assertEquals(100, page.items.size)
            assertEquals(index > 0, page.hasPrevious)
            assertEquals(index < 99, page.hasNext)
            page.items
        }

        assertEquals(entries, visited)
    }

    @Test fun emptyAndExactBoundariesDoNotAddPhantomPages() {
        val empty = manualServerPage(emptyList<Int>(), Int.MAX_VALUE)
        assertEquals(0, empty.pageIndex)
        assertEquals(0, empty.pageCount)
        assertEquals(0, empty.startIndex)
        assertEquals(0, empty.total)
        assertTrue(empty.items.isEmpty())
        assertFalse(empty.hasPrevious)
        assertFalse(empty.hasNext)

        for (size in listOf(1, 99, 100)) {
            val page = manualServerPage((0 until size).toList(), 1)
            assertEquals(1, page.pageCount)
            assertEquals(size, page.items.size)
            assertFalse(page.hasNext)
        }

        val page = manualServerPage((0 until 101).toList(), 1)
        assertEquals(2, page.pageCount)
        assertEquals(100, page.startIndex)
        assertEquals(listOf(100), page.items)
    }

    @Test fun outOfRangeRequestsClampAfterCatalogShrinks() {
        val entries = (0 until 235).toList()

        assertEquals(0, manualServerPage(entries, Int.MIN_VALUE).pageIndex)
        val last = manualServerPage(entries, Int.MAX_VALUE)
        assertEquals(2, last.pageIndex)
        assertEquals((200 until 235).toList(), last.items)
        assertTrue(last.hasPrevious)
        assertFalse(last.hasNext)

        val reduced = manualServerPage(entries.take(102), last.pageIndex)
        assertEquals(1, reduced.pageIndex)
        assertEquals(listOf(100, 101), reduced.items)
    }

    @Test fun oversizedVirtualListReadsOnlyTheRequestedTailWithoutOverflow() {
        var reads = 0
        val entries = object : AbstractList<Int>() {
            override val size = Int.MAX_VALUE
            override fun get(index: Int): Int {
                require(index in 0 until size)
                reads++
                return index
            }
        }

        val page = manualServerPage(entries, Int.MAX_VALUE)
        assertEquals(21_474_837, page.pageCount)
        assertEquals(2_147_483_600, page.startIndex)
        assertEquals((2_147_483_600 until Int.MAX_VALUE).toList(), page.items)
        assertEquals(47, reads)
    }
}
