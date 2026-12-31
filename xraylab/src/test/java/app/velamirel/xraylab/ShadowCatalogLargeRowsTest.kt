package app.velamirel.xraylab

import javax.crypto.KeyGenerator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ShadowCatalogLargeRowsTest {
    @get:Rule val folder = TemporaryFolder()

    @Test fun tenThousandMaximumSizeSyntheticRowsSurviveReopen() {
        val file = folder.root.resolve("large-rows.synthetic")
        val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
        fun row(index: Int): String = "fixture-$index.example/".padEnd(4096, 'z')
        val beforeWrite = System.nanoTime()
        ShadowCatalogFile(file, key).write((0 until 10_000).asSequence().map(::row), 10_000)
        val beforeRead = System.nanoTime()
        val actual = ShadowCatalogFile(file, key).read()
        val afterRead = System.nanoTime()
        assertEquals(10_000, actual.size)
        actual.forEachIndexed { index, value -> assertEquals(row(index), value) }
        println("ShadowCatalogMaxRows JVM profiles=10000 bytes=" + file.length() +
            " writeMs=" + (beforeRead - beforeWrite) / 1_000_000 +
            " readMs=" + (afterRead - beforeRead) / 1_000_000)
    }

    @Test fun unexpectedTrailingDataIsRejectedBeforeReturningRows() {
        val file = folder.root.resolve("trailing.synthetic")
        val key = KeyGenerator.getInstance("AES").apply { init(128) }.generateKey()
        val shadow = ShadowCatalogFile(file, key)
        shadow.write(sequenceOf("trailing-fixture.example"), 1)
        assertEquals(listOf("trailing-fixture.example"), shadow.read())
        file.appendBytes(byteArrayOf(0))
        assertThrows(IllegalArgumentException::class.java) { shadow.read() }
    }
}
