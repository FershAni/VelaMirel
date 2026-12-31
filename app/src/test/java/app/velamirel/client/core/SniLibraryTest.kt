package app.velamirel.client.core

import org.junit.Assert.assertEquals
import org.junit.Test

class SniLibraryTest {
    @Test fun normalizationMergesEquivalentNamesAndKeepsFirstAppearance() {
        val ascii = "xn--e1afmkfd.xn--p1ai"
        val library = SniLibrary(
            custom = linkedSetOf(" Пример.РФ ", "YA.ru", "Edge.Example", ascii, "edge.example"),
            favorites = linkedSetOf("EDGE.EXAMPLE", "Пример.рф", ascii, "ya.RU"),
            wifi = "ПРИМЕР.РФ",
            mobile = " YA.RU ",
        ).normalized()

        assertEquals(listOf(ascii, "edge.example"), library.custom.toList())
        assertEquals(setOf("edge.example", ascii, "ya.ru"), library.favorites)
        assertEquals(ascii, library.wifi)
        assertEquals("ya.ru", library.mobile)
        assertEquals(library, library.normalized())
    }

    @Test fun malformedNamesAndUnknownReferencesAreDiscarded() {
        val malformed = setOf("", "https://ya.ru", "ya.ru:443", "127.0.0.1", "edge..example", "a\u200Bb.example")
        val raw = SniLibrary(
            custom = malformed,
            favorites = malformed + "missing.example",
            wifi = "https://ya.ru",
            mobile = "missing.example",
        )
        assertEquals(SniLibrary(), raw.normalized())
    }

    @Test fun capacityCountsOnlyDistinctValidCustomNames() {
        assertEquals(64, SniLibrary.MAX_CUSTOM)
        val names = (1..64).map { "edge-$it.example" }
        val overflow = "edge-65.example"
        val raw = SniLibrary(
            custom = linkedSetOf("ya.ru", "invalid", "EDGE-1.EXAMPLE") + names + overflow,
            favorites = setOf("ya.ru", names.last(), overflow),
            wifi = names.last(),
            mobile = overflow,
        )
        val clean = raw.normalized()
        assertEquals(names, clean.custom.toList())
        assertEquals(setOf("ya.ru", names.last()), clean.favorites)
        assertEquals(names.last(), clean.wifi)
        assertEquals("", clean.mobile)
    }

    @Test fun manualNameOutsideLibraryOverridesBothResultsWithoutChangingThem() {
        val library = SniLibrary(wifi = "ya.ru", mobile = "chatgpt.com")
        for (mobile in listOf(false, true)) {
            assertEquals("manual.example", library.effective("manual.example", mobile))
            val saved = if (mobile) "chatgpt.com" else "ya.ru"
            assertEquals(saved, library.saved(mobile))
            assertEquals(saved, library.effective("", mobile))
        }
    }

    @Test fun savingOrReplacingOneResultLeavesTheOtherNetworkAlone() {
        val original = SniLibrary(custom = setOf("edge.example"), favorites = setOf("ya.ru"))
        val wifi = original.withResult(false, "EdGe.Example")
        assertEquals(original.copy(wifi = "edge.example"), wifi)
        assertEquals("", wifi.effective("", true))
        val both = wifi.withResult(true, "CHATGPT.COM")
        assertEquals(wifi.copy(mobile = "chatgpt.com"), both)
        assertEquals(both.copy(wifi = "ya.ru"), both.withResult(false, "ya.ru"))
        assertEquals(both.copy(mobile = "ya.ru"), both.withResult(true, "ya.ru"))
    }

    @Test fun invalidOrMissingResultCanOnlyClearItsOwnSlot() {
        val library = SniLibrary(wifi = "ya.ru", mobile = "chatgpt.com")
        for (name in listOf("missing.example", "ya.ru:443", "chatgpt.com/path")) {
            assertEquals(name, library.copy(wifi = ""), library.withResult(false, name))
            assertEquals(name, library.copy(mobile = ""), library.withResult(true, name))
        }
    }

    @Test fun clearingBothResultsPreservesNamesAndFavoritesWithoutPromotingThem() {
        val library = SniLibrary(
            custom = setOf("edge.example"),
            favorites = setOf("edge.example", "ya.ru"),
            wifi = "edge.example",
            mobile = "ya.ru",
        )
        val reset = library.withResult(true, "").withResult(false, "")
        assertEquals(library.copy(wifi = "", mobile = ""), reset)
        assertEquals("", reset.effective("", false))
        assertEquals("", reset.effective("", true))
    }

    @Test fun replacingCustomDomainDropsItsFavoriteAndProofUntilCheckedAgain() {
        val library = SniLibrary(
            custom = setOf("old.example"),
            favorites = setOf("old.example", "ya.ru"),
            wifi = "old.example",
            mobile = "ya.ru",
        )
        val edited = library.copy(custom = setOf("new.example")).normalized()
        assertEquals(
            SniLibrary(custom = setOf("new.example"), favorites = setOf("ya.ru"), mobile = "ya.ru"),
            edited,
        )
        assertEquals(edited, edited.withResult(false, "old.example"))
        assertEquals("new.example", edited.withResult(false, "new.example").wifi)
    }
}
