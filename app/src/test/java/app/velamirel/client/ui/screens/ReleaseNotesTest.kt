package app.velamirel.client.ui.screens

import androidx.compose.ui.text.font.FontWeight
import org.junit.Assert.assertEquals
import org.junit.Test

class ReleaseNotesTest {
    private val banner = "![Vela Mirel FIX](https://raw.githubusercontent.com/FershAni/VelaMirel/abc/docs/design/releases/vela-mirel-fix.png)"

    @Test
    fun keepsWarningAndInstructionsWithoutBannerOrGithubMarkup() {
        val markdown = """
            $banner

            ### Известное ограничение
            > [!WARNING]
            > В **гибриде** первый звонок может зависнуть.
            > Выберите **AWG** или **MASQUE**.

            ### Как обновиться
            - Установите [APK](https://example.invalid/app.apk) поверх текущей версии.
            - Сверьте сумму с `SHA256SUMS.txt`.
        """.trimIndent()
        val expected = """
            Известное ограничение
            В гибриде первый звонок может зависнуть.
            Выберите AWG или MASQUE.

            Как обновиться
            • Установите APK поверх текущей версии.
            • Сверьте сумму с SHA256SUMS.txt.
        """.trimIndent()
        val notes = releaseNotesForDisplay(markdown.replace("\n", "\r\n"))
        assertEquals(expected, notes.text)
        val heading = notes.spanStyles.single { it.start == 0 }
        assertEquals("Известное ограничение".length, heading.end)
        assertEquals(FontWeight.Bold, heading.item.fontWeight)
        assertEquals("", releaseNotesForDisplay(banner).text)
    }

    @Test
    fun keepsCompatibilityWithoutRepeatingSheetTitleOrInactiveFooterLinks() {
        val notes = "$banner\n\n**Исправление** · Android 7.0+ · Android TV\n\nОписание\n\n### Сообщество\n\n[Новости](https://example.invalid)"
        assertEquals("Android 7.0+ · Android TV\n\nОписание", releaseNotesForDisplay(notes).text)
    }

    @Test
    fun keepsApkNamesPairedWithDeviceDescriptionsWithoutTableSyntax() {
        val table = """
            | APK | Для каких устройств |
            | :--- | ---: |
            | `arm64-v8a` | Большинство телефонов |
            | `x86_64` | Эмуляторы |
            | `universal` | Если не знаете архитектуру |
        """.trimIndent()
        val expected = """
            APK — Для каких устройств
            arm64-v8a — Большинство телефонов
            x86_64 — Эмуляторы
            universal — Если не знаете архитектуру
        """.trimIndent()
        assertEquals(expected, releaseNotesForDisplay(table).text)
    }

    @Test
    fun preservesPlainTextFromEarlierReleases() {
        val notes = "DPI + WARP, Wi-Fi → LTE.\n\nAPK for x86_64 and arm64-v8a."
        assertEquals(notes, releaseNotesForDisplay(notes).text)
        assertEquals("", releaseNotesForDisplay(" \r\n\t").text)
    }

    @Test
    fun keepsChecksumInstructionsPastTheFormerLimit() {
        val changes = "Описание изменений в приложении.\n".repeat(80)
        val checksum = "0123456789abcdef".repeat(4)
        val markdown = "$banner\n$changes\n### Проверка APK\nСверьте SHA-256 с [SHA256SUMS.txt](https://example.invalid/sums).\n`$checksum`"
        val expected = "$changes\nПроверка APK\nСверьте SHA-256 с SHA256SUMS.txt.\n$checksum"
        assertEquals(expected, releaseNotesForDisplay(markdown).text)
    }

    @Test
    fun countsOnlyDisplayedTextTowardTheLimit() {
        val full = "я".repeat(12_000)
        val markdown = "$banner\n\n**$full**"
        assertEquals(full, releaseNotesForDisplay(markdown).text)
        assertEquals("$full…", releaseNotesForDisplay("$markdown!").text)
    }

    @Test
    fun truncationKeepsOnlyCompleteSurrogatePairs() {
        val phone = "\uD83D\uDCF1"
        val prefix = "A".repeat(11_998)
        assertEquals("$prefix$phone…", releaseNotesForDisplay("$prefix$phone!").text)
        assertEquals("$prefix!…", releaseNotesForDisplay("$prefix!$phone").text)
    }
}
