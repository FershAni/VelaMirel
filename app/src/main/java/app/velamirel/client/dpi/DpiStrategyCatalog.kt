package app.velamirel.client.dpi

/**
 * Persisted user-authored ByeDPI / ByeByeDPI / Flowseal-compatible CLI strategy.
 */
data class SavedDpiStrategy(
    val id: String,
    val name: String,
    val args: String,
)

/**
 * Curated clean-room template offered in the Strategy Studio sheet.
 */
data class DpiStrategyTemplate(
    val id: String,
    val nameRu: String,
    val nameEn: String,
    val descRu: String,
    val descEn: String,
    val args: String,
)

enum class DpiSnippetCategory {
    SPLIT,
    FAKE,
    OOB_HTTP_16KB,
    POSITIONS,
    GROUPS_FILTERS,
}

data class DpiSnippetChip(
    val category: DpiSnippetCategory,
    val label: String,
    val token: String,
    val hintRu: String,
    val hintEn: String,
    val attachToPreviousOffset: Boolean = false,
)

/**
 * Pure-Kotlin live validation result mirroring `vela-dpi/src/strategy_dsl.rs` rules.
 */
data class DpiStrategyValidation(
    val ok: Boolean,
    val normalizedArgs: String,
    val groupCount: Int,
    val hasFake: Boolean,
    val hasOob: Boolean,
    val hasTlsRec: Boolean,
    val hasAnti16kb: Boolean = false,
    val hasDropSack: Boolean = false,
    val hasHostFilter: Boolean = false,
    val hasCircular: Boolean = false,
    val warnings: List<String>,
    val error: String? = null,
)

object DpiStrategyCatalog {
    const val MAX_SAVED_STRATEGIES = 32
    const val MAX_STRATEGY_NAME_LEN = 48
    const val MAX_STRATEGY_ARGS_LEN = 1024
    const val DEFAULT_PLACEHOLDER_SNI = "www.google.com"

    val BUILT_IN_TEMPLATES: List<DpiStrategyTemplate> = listOf(
        DpiStrategyTemplate(
            id = "flowseal_multirec",
            nameRu = "Flowseal MultiRec (Чистый)",
            nameEn = "Flowseal MultiRec (Clean)",
            descRu = "Многозаписное разбиение TLS без задержек TTL — быстро на Wi-Fi",
            descEn = "Multi-record TLS split without low-TTL drops — fast on Wi-Fi",
            args = "-r1+s -r1+sm -s0+s -s0+sm -s0+se",
        ),
        DpiStrategyTemplate(
            id = "rostelecom_hostfake_clean",
            nameRu = "Ростелеком / Дом.ру (Без OOB)",
            nameEn = "Rostelecom / Home ISP (OOB-free)",
            descRu = "Безопасный старт без OOB (не ловит SYN-бан), HostFakeSplit в резерве",
            descEn = "OOB-free primary split with HostFakeSplit disorder fallback",
            args = "-r1+s -r1+sm -s0+s -s0+sm -s0+se -At,r --hostfakesplit midsld,disorder -n mail.ru",
        ),
        DpiStrategyTemplate(
            id = "pqtls_sni_disorder",
            nameRu = "PQ-TLS SNI Disorder",
            nameEn = "PQ-TLS SNI Disorder",
            descRu = "Обход длинных Chrome X25519MLKEM768 ClientHello с поздним SNI",
            descEn = "Split + low-TTL disorder across late-SNI PQ-TLS handshakes",
            args = "-r1+sm -d1 -s0+sm -s3+s -At,r -f-1 -r1+s --autottl 2:3-4 -n www.google.com",
        ),
        DpiStrategyTemplate(
            id = "tele2_chameleon_autottl",
            nameRu = "Tele2 / Мобильный Chameleon",
            nameEn = "Tele2 / Mobile Chameleon",
            descRu = "Fake Chameleon под www.google.com с безопасным AutoTTL и rndsni",
            descEn = "Fake Chameleon matching www.google.com with safe AutoTTL & rndsni",
            args = "-f-1 -r1+s --autottl 2:3-4 -n www.google.com -Q orig,rand,rndsni",
        ),
        DpiStrategyTemplate(
            id = "aggressive_16kb_sack",
            nameRu = "Анти-16KB + Drop SACK",
            nameEn = "Anti-16KB + Drop SACK",
            descRu = "Адаптированный зажим окна 1024:2097152 и сброс SACK против 16 КБ",
            descEn = "Adapted 1024:2097152 window clamp and SACK drop against 16 KiB shaping",
            args = "-r1+s -r1+sm -s0+s -s0+sm -s0+se --wssize 1024:2097152 -Y",
        ),
        DpiStrategyTemplate(
            id = "googlevideo_per_host",
            nameRu = "Только YouTube / GGC (-H)",
            nameEn = "YouTube / GGC only (-H)",
            descRu = "Агрессивная обработка только для googlevideo.com и youtube.com",
            descEn = "Scoped anti-16KB rules strictly for googlevideo.com & youtube.com",
            args = "-H googlevideo.com,youtube.com -r1+s -r1+sm -s0+s -s0+sm --wssize 1024:2097152 -Y -At,r -f-1 -r1+s --autottl 2:2-4 -n www.google.com",
        ),
        DpiStrategyTemplate(
            id = "mts_megafon_16kb_pq",
            nameRu = "МТС / МегаФон (MSS + PQ)",
            nameEn = "MTS / MegaFon (MSS + PQ)",
            descRu = "Малый MSS 216 + MultiRec + резерв Chameleon и DisOOB",
            descEn = "Small MSS 216 + MultiRec with Chameleon & DisOOB fallback",
            args = "-r1+s -r1+sm --mss 216 -d1 -s0+sm --wssize 1024:2097152 -At,r -f-1 -r1+s --autottl 2:2-4 -n www.google.com -At,s -q1 -t1 -r1+s",
        ),
        DpiStrategyTemplate(
            id = "mobile_disoob_rescue",
            nameRu = "Мобильный DisOOB Rescue",
            nameEn = "Mobile DisOOB Rescue",
            descRu = "Срочный байт с TTL=1 и резервным Chameleon Fake",
            descEn = "Low-TTL urgent byte with Chameleon fake fallback",
            args = "-q1 -t1 -r1+s -At,r -f-1 -r1+s --autottl 2:2-4 -n www.google.com",
        ),
        DpiStrategyTemplate(
            id = "http_tls_combo",
            nameRu = "HTTP + TLS Комбо (-M)",
            nameEn = "HTTP + TLS Combo (-M)",
            descRu = "Обфускация HTTP-заголовков (hOsT:, домен, пробел, EOL) + TLS split",
            descEn = "Plaintext HTTP header evasion (hOsT:, domain case, space, EOL) + TLS split",
            args = "-Mh,d,r,e --methodeol -r1+s -s0+sm -s0+se",
        ),
        DpiStrategyTemplate(
            id = "byedpi_circular_universal",
            nameRu = "Универсальный Circular (4 группы)",
            nameEn = "Universal Circular (4 groups)",
            descRu = "Круговая ротация 4 непересекающихся методов с кэшем хостов",
            descEn = "Circular rotation across 4 orthogonal groups with host caching",
            args = "-r1+s -r1+sm -s0+s -s0+sm -s0+se --circular --host-cache -At,r -d1 -s0+sm -s3+s -At,r --hostfakesplit midsld,disorder -n www.google.com -At,s -f-1 -r1+s --autottl 2:3-4 -n www.google.com",
        ),
    )

    val CATEGORIZED_SNIPPETS: List<DpiSnippetChip> = listOf(
        // 1. SPLIT
        DpiSnippetChip(DpiSnippetCategory.SPLIT, "-r1+s", "-r1+s", "Разрез TLS-записи у начала SNI", "Split TLS record at SNI start"),
        DpiSnippetChip(DpiSnippetCategory.SPLIT, "-r1+sm", "-r1+sm", "Разрез TLS-записи в середине домена", "Split TLS record at SLD midpoint"),
        DpiSnippetChip(DpiSnippetCategory.SPLIT, "--no-tlsrec", "--no-tlsrec", "Отключить разрез TLS-записей", "Disable TLS record splitting"),
        DpiSnippetChip(DpiSnippetCategory.SPLIT, "-s1", "-s1", "TCP split после 1-го байта", "TCP split after byte 1"),
        DpiSnippetChip(DpiSnippetCategory.SPLIT, "-s0+s", "-s0+s", "TCP split перед SNI/Host", "TCP split right before SNI/Host"),
        DpiSnippetChip(DpiSnippetCategory.SPLIT, "-s0+sm", "-s0+sm", "TCP split в середине SLD", "TCP split at SLD midpoint"),
        DpiSnippetChip(DpiSnippetCategory.SPLIT, "-s0+se", "-s0+se", "TCP split в конце SNI/Host", "TCP split at end of SNI/Host"),
        DpiSnippetChip(DpiSnippetCategory.SPLIT, "-s-1", "-s-1", "TCP split перед последним байтом", "TCP split before final byte"),
        DpiSnippetChip(DpiSnippetCategory.SPLIT, "-d1", "-d1", "Disorder (TTL=1) на 1-м байте", "Low-TTL disorder on byte 1"),
        DpiSnippetChip(DpiSnippetCategory.SPLIT, "-d3+s", "-d3+s", "Disorder на SNI+3", "Low-TTL disorder at SNI+3"),
        DpiSnippetChip(DpiSnippetCategory.SPLIT, "--multidisorder 1", "--multidisorder 1", "Мульти-disorder сегментов", "Multi-slice low-TTL disorder"),

        // 2. FAKE
        DpiSnippetChip(DpiSnippetCategory.FAKE, "-f-1", "-f-1", "Фейковый ClientHello (vmsplice) до конца", "Sequence-aligned vmsplice fake"),
        DpiSnippetChip(DpiSnippetCategory.FAKE, "--chameleon", "--chameleon", "Клон настоящего ClientHello (orig+rand)", "Cloned ClientHello chameleon decoy"),
        DpiSnippetChip(DpiSnippetCategory.FAKE, "--hostfakesplit", "--hostfakesplit midsld,disorder", "Фейк-SNI по длине с disorder", "Exact-length HostFakeSplit + disorder"),
        DpiSnippetChip(DpiSnippetCategory.FAKE, "hfs chunks=3", "--hostfakesplit host,chunks=3", "3-фрагментный HostFakeSplit", "3-chunk HostFakeSplit at host"),
        DpiSnippetChip(DpiSnippetCategory.FAKE, "--autottl 2:3-4", "--autottl 2:3-4", "Безопасный AutoTTL (для GGC/мобильных)", "Safe AutoTTL capped at 4 hops"),
        DpiSnippetChip(DpiSnippetCategory.FAKE, "--autottl 3:2-5", "--autottl 3:2-5", "Консервативный AutoTTL (домашний ISP)", "Conservative AutoTTL 2..5"),
        DpiSnippetChip(DpiSnippetCategory.FAKE, "-t4", "-t4", "Фиксированный TTL=4 для фейков", "Fixed fake TTL=4"),
        DpiSnippetChip(DpiSnippetCategory.FAKE, "-n google", "-n www.google.com", "Фейковый SNI под YouTube/Google", "Fake SNI domain for Google/YouTube"),
        DpiSnippetChip(DpiSnippetCategory.FAKE, "-n mail.ru", "-n mail.ru", "Фейковый SNI белый список РФ", "Allowlisted RU decoy SNI"),
        DpiSnippetChip(DpiSnippetCategory.FAKE, "-O1", "-O1", "Смещение старта фейка (offset 1)", "Start fake window at offset 1"),
        DpiSnippetChip(DpiSnippetCategory.FAKE, "-Q orig,rand", "-Q orig,rand", "Клон + случайный Random", "Clone original + randomize Random"),
        DpiSnippetChip(DpiSnippetCategory.FAKE, "--tls-mod grease", "--tls-mod orig,rand,dupsid,grease", "GREASE + dupsid в фейковом TLS", "GREASE + dupsid fake TLS mods"),
        DpiSnippetChip(DpiSnippetCategory.FAKE, "--tls-mod rndsni", "--tls-mod rndsni,padencap", "Случайный поддомен + padding", "Randomized decoy subdomain + padding"),

        // 3. OOB / HTTP / 16KB
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "-o1", "-o1", "Срочный MSG_OOB байт (не в группе 1 РФ)", "Urgent MSG_OOB byte (avoid g0 on RT)"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "-o1+s", "-o1+s", "MSG_OOB на старте SNI", "MSG_OOB at SNI+1"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "-q1 -t1", "-q1 -t1", "DisOOB: TTL=1 + срочный байт", "DisOOB: low-TTL + urgent byte"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "-e a", "-e a", "Кастомный байт OOB ('a')", "Custom OOB decoy byte ('a')"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "-Mh", "-Mh", "HTTP: смена регистра hOsT:", "HTTP: mixed-case hOsT: header"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "-Md", "-Md", "HTTP: смена регистра домена", "HTTP: mixed-case Host domain"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "-Mr", "-Mr", "HTTP: двойной пробел после метода", "HTTP: extra space after method"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "-Me", "-Me", "HTTP: замена CRLF на LF", "HTTP: Unix LF header endings"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "--methodeol", "--methodeol", "HTTP: перенос строки перед методом", "HTTP: prepend EOL before method"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "--wssize", "--wssize 1024:2097152", "Анти-16КБ окно TCP (автосброс 20 КБ)", "Anti-16KB TCP window clamp"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "--rcvbuf", "--rcvbuf 512:262144", "Временное сжатие SO_RCVBUF", "Temporary SO_RCVBUF clamp"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "--mss 216", "--mss 216", "Малый MSS для нарезки ClientHello", "Small ClientHello MSS slicing"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "-Y", "-Y", "cBPF фильтр сброса SACK", "cBPF SACK-drop during handshake"),
        DpiSnippetChip(DpiSnippetCategory.OOB_HTTP_16KB, "--no-drop-sack", "--no-drop-sack", "Сохранить SACK (для disorder)", "Keep SACK enabled for disorder"),

        // 4. POSITIONS
        DpiSnippetChip(DpiSnippetCategory.POSITIONS, "+s", "+s", "Якорь: старт SNI / Host", "Anchor: SNI / Host start", attachToPreviousOffset = true),
        DpiSnippetChip(DpiSnippetCategory.POSITIONS, "+sm", "+sm", "Якорь: середина SLD домена", "Anchor: SLD midpoint", attachToPreviousOffset = true),
        DpiSnippetChip(DpiSnippetCategory.POSITIONS, "+se", "+se", "Якорь: конец SNI / Host", "Anchor: SNI / Host end", attachToPreviousOffset = true),
        DpiSnippetChip(DpiSnippetCategory.POSITIONS, "+h", "+h", "Якорь: старт Host / SNI", "Anchor: Host / SNI start", attachToPreviousOffset = true),
        DpiSnippetChip(DpiSnippetCategory.POSITIONS, "+he", "+he", "Якорь: конец HTTP-заголовков", "Anchor: HTTP header end", attachToPreviousOffset = true),
        DpiSnippetChip(DpiSnippetCategory.POSITIONS, "+n", "+n", "Якорь: от конца пакета", "Anchor: from packet end", attachToPreviousOffset = true),
        DpiSnippetChip(DpiSnippetCategory.POSITIONS, "1:3:2+s", "1:3:2+s", "Повторы: старт 1, 3 раза, шаг 2 у SNI", "Repeats: offset 1, 3x, step 2 at SNI"),
        DpiSnippetChip(DpiSnippetCategory.POSITIONS, "midsld", "midsld", "Символьный срез середины SLD", "Symbolic SLD midpoint"),
        DpiSnippetChip(DpiSnippetCategory.POSITIONS, "endsld", "endsld", "Символьный срез конца SLD", "Symbolic SLD end"),
        DpiSnippetChip(DpiSnippetCategory.POSITIONS, "endhost", "endhost", "Символьный срез конца Host", "Symbolic Host end"),
        DpiSnippetChip(DpiSnippetCategory.POSITIONS, "sniext", "sniext", "Символьный срез SNI-расширения", "Symbolic SNI extension offset"),

        // 5. GROUPS / FILTERS / QUIC
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "-At,r", "-At,r", "Следующая группа при RST/таймауте/302", "Next group on RST/timeout/redirect"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "-At,r,s", "-At,r,s", "Переход при RST, 302 или TLS Alert", "Next group on RST/redirect/TLS alert"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "-As", "-As", "Переход только при TLS Alert", "Next group on TLS alert only"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "-An", "-An", "Запретить переход дальше", "Disable failover to next group"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "-Kt", "-Kt", "Фильтр группы: только TLS", "Protocol filter: TLS only"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "-Kh", "-Kh", "Фильтр группы: только HTTP", "Protocol filter: HTTP only"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "-Kq", "-Kq", "Фильтр группы: только UDP/QUIC", "Protocol filter: UDP/QUIC only"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "-H googlevideo", "-H googlevideo.com", "Фильтр по домену и поддоменам", "Host suffix filter"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "-V443", "-V443", "Фильтр по порту 443", "Port filter 443"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "--drop-quic", "--drop-quic", "Подавить QUIC (мгновенный переход на TCP)", "Drop QUIC for fast TCP fallback"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "--quic-upgrade", "--quic-upgrade --quic-rand", "QUIC v2 decoy + случайный CID", "QUIC v2 decoy + random CID"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "-a4", "-a4", "4 UDP-фейка для QUIC/Voice", "4 UDP fake repeats"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "--circular", "--circular", "Круговая ротация групп", "Circular group rotation"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "-Ls", "-Ls", "Поднимать рабочую группу вверх", "Promote working group (no --circular)"),
        DpiSnippetChip(DpiSnippetCategory.GROUPS_FILTERS, "-T1.5:16384", "-T1.5:16384", "Таймаут 1.5с с отсечкой 16 КБ", "1.5s timeout capped at 16 KiB"),
    )

    val BUILDER_SNIPPETS: List<Pair<String, String>> = listOf(
        "TLSRec" to "-r1+s",
        "Split SNI" to "-s0+sm",
        "Disorder" to "-d1",
        "OOB" to "-o1",
        "DisOOB" to "-q1 -t1",
        "Fake Chameleon" to "-f-1 --autottl 2:3-4 -n www.google.com",
        "HostFakeSplit" to "--hostfakesplit midsld,disorder",
        "Anti-16KB" to "--wssize 1024:2097152",
        "Drop SACK" to "-Y",
        "Next -A" to "-At,r",
    )

    private val UNSUPPORTED_ROOT_LONG = setOf(
        "md5sig", "badsum", "badseq", "seqovl", "tcp-ts", "ip-id", "ip-id-seq",
        "repeats", "dup", "dup-ttl", "dpi-desync-fooling",
        "filter-tcp", "filter-udp", "filter-l7", "wf-tcp", "wf-udp",
    )
    private val KNOWN_LONG = setOf(
        "auto", "new", "auto-mode", "circular", "circular-cfg", "host-cache", "no-host-cache",
        "proto", "payload", "hosts", "pf", "tlsrec", "no-tlsrec", "split", "multisplit",
        "disorder", "multidisorder", "oob", "disoob", "fake", "chameleon",
        "hostfakesplit", "ttl", "disorder-ttl", "autottl", "fake-sni", "fake-host",
        "fake-offset", "fake-tls-mod", "tls-mod", "tlsminor", "tls-minor",
        "mod-http", "methodeol", "oob-data",
        "wssize", "anti-16kb", "rcvbuf", "drop-sack", "no-drop-sack", "tiny-mss", "mss",
        "drop-quic", "quic-upgrade", "quic-rand", "udp-fake",
        "fake-tls", "fake-http", "fake-data",
    )
    private val KNOWN_SHORT_ACTION = setOf('r', 's', 'd', 'o', 'q', 'f')
    private val KNOWN_SHORT_OTHER = setOf(
        'A', 'L', 'K', 'H', 'V', 't', 'n', 'O', 'Q', 'm', 'M', 'e', 'a', 'T', 'W', 'Y', 'E', 'g',
    )
    private val SYMBOLIC_OFFSETS = setOf("midsld", "endsld", "host", "endhost", "sniext")
    private val VALID_POS_ANCHORS = setOf(
        "sm", "sl", "m", "midsld", "hm", "sd", "nm", "se", "e", "endhost", "s", "h", "host", "he", "n",
    )
    private val VALID_PROTO_KEYWORDS = setOf(
        "t", "tls", "https", "tls_client_hello",
        "h", "http", "http_req",
        "u", "udp", "q", "quic", "quic_initial",
        "d", "discord", "s", "stun", "w", "wg", "wireguard", "l", "dtls", "i", "ipv4",
    )
    private val VALID_PROTO_LETTERS = setOf('t', 'h', 'u', 'q', 'd', 's', 'w', 'l', 'i')

    fun substitutePlaceholders(raw: String, defaultSni: String = DEFAULT_PLACEHOLDER_SNI): String =
        raw.replace("{sni}", defaultSni, ignoreCase = true)

    fun sanitizeName(raw: String): String = raw.trim().replace(Regex("\\s+"), " ").take(MAX_STRATEGY_NAME_LEN)

    fun sanitizeArgs(raw: String): String =
        substitutePlaceholders(raw)
            .trim()
            .replace('\n', ' ')
            .replace(Regex("\\s+"), " ")
            .take(MAX_STRATEGY_ARGS_LEN)

    fun insertSnippetSmart(current: String, chip: DpiSnippetChip): String {
        val trimmed = current.trimEnd()
        val next = if (trimmed.isEmpty()) {
            chip.token
        } else if (chip.attachToPreviousOffset && trimmed.last().let { it.isDigit() || it == ':' }) {
            "$trimmed${chip.token}"
        } else {
            "$trimmed ${chip.token}"
        }
        return next.take(MAX_STRATEGY_ARGS_LEN)
    }

    fun tokenize(raw: String): List<String> {
        val out = ArrayList<String>()
        val cur = StringBuilder()
        var quote: Char? = null
        var escaped = false
        for (ch in raw) {
            if (escaped) {
                cur.append(ch)
                escaped = false
                continue
            }
            if (quote != null) {
                when {
                    ch == '\\' && quote == '"' -> escaped = true
                    ch == quote -> quote = null
                    else -> cur.append(ch)
                }
                continue
            }
            when {
                ch == '\'' || ch == '"' -> quote = ch
                ch == '\\' -> escaped = true
                ch.isWhitespace() -> if (cur.isNotEmpty()) {
                    out.add(cur.toString())
                    cur.setLength(0)
                }
                else -> cur.append(ch)
            }
        }
        if (escaped) cur.append('\\')
        if (cur.isNotEmpty()) out.add(cur.toString())
        return out
    }

    fun validateByeDpiStrategy(raw: String): DpiStrategyValidation {
        val normalized = sanitizeArgs(raw)
        if (normalized.isEmpty()) {
            return invalidResult("", "empty", emptyList())
        }
        val tokens = tokenize(normalized)
        var groupCount = 0
        var curHasAction = false
        var group0HasOob = false
        var hasFake = false
        var hasOob = false
        var hasTlsRec = false
        var hasAnti16kb = false
        var hasDropSack = false
        var hasHostFilter = false
        var hasCircular = false
        var curCircular = false
        var curAutoSwap = false
        val warnings = LinkedHashSet<String>()

        fun flushGroup() {
            if (curCircular && curAutoSwap) {
                warnings.add("--circular conflicts with -Ls; ignoring -Ls")
            }
            curCircular = false
            curAutoSwap = false
            if (curHasAction) {
                groupCount++
                curHasAction = false
            }
        }

        var i = 0
        while (i < tokens.size) {
            val tok = tokens[i]
            i++

            if (tok.startsWith("--")) {
                val body = tok.substring(2)
                val eqIdx = body.indexOf('=')
                val name = (if (eqIdx >= 0) body.substring(0, eqIdx) else body).lowercase()
                val eqVal = if (eqIdx >= 0) body.substring(eqIdx + 1) else null

                if (name in UNSUPPORTED_ROOT_LONG) {
                    if (eqVal == null && i < tokens.size && !tokens[i].startsWith('-')) i++
                    warnings.add("--$name requires raw/root/WinDivert (skipped on Android)")
                    continue
                }
                if (name !in KNOWN_LONG) {
                    warnings.add("unknown option --$name")
                    continue
                }
                when (name) {
                    "auto" -> {
                        val trig = eqVal ?: if (i < tokens.size && !tokens[i].startsWith('-')) tokens[i++] else "t,r,s"
                        if (!trig.lowercase().equals("n") && !trig.lowercase().equals("none") || curHasAction) {
                            flushGroup()
                        }
                    }
                    "new" -> {
                        warnings.add("--new mapped to -At,r,s")
                        flushGroup()
                    }
                    "auto-mode" -> {
                        val v = eqVal ?: if (i < tokens.size && !tokens[i].startsWith('-')) tokens[i++] else ""
                        if (v.lowercase().startsWith("s")) curAutoSwap = true
                    }
                    "circular" -> {
                        hasCircular = true
                        curCircular = true
                    }
                    "circular-cfg" -> {
                        hasCircular = true
                        curCircular = true
                        if (eqVal == null && i < tokens.size && !tokens[i].startsWith('-')) i++
                    }
                    "host-cache", "no-host-cache", "no-tlsrec" -> Unit
                    "hosts" -> {
                        if (eqVal == null && i < tokens.size && !tokens[i].startsWith('-')) i++
                        hasHostFilter = true
                    }
                    "proto", "payload" -> {
                        val v = eqVal ?: if (i < tokens.size && !tokens[i].startsWith('-')) tokens[i++] else ""
                        if (!isValidProtoSpec(v)) {
                            return invalidResult(normalized, "proto:$v", warnings.toList())
                        }
                    }
                    "mod-http" -> {
                        if (eqVal == null && i < tokens.size && !tokens[i].startsWith('-')) i++
                        curHasAction = true
                    }
                    "pf", "fake-sni", "fake-host", "fake-tls-mod", "tls-mod",
                    "oob-data", "fake-tls", "fake-http", "fake-data" -> {
                        if (eqVal == null && i < tokens.size && !tokens[i].startsWith('-')) i++
                        if (name in setOf("fake-tls", "fake-http", "fake-data")) {
                            warnings.add("--$name uses synthesized decoy")
                        }
                    }
                    "methodeol" -> curHasAction = true
                    "wssize", "anti-16kb" -> {
                        val v = eqVal ?: if (i < tokens.size && !tokens[i].startsWith('-')) tokens[i++] else ""
                        hasAnti16kb = true
                        curHasAction = true
                        checkWssizeAdaptWarning(v, warnings)
                    }
                    "rcvbuf" -> {
                        if (eqVal == null && i < tokens.size && !tokens[i].startsWith('-')) i++
                        curHasAction = true
                    }
                    "tiny-mss", "mss" -> {
                        if (eqVal == null && i < tokens.size && !tokens[i].startsWith('-')) i++
                        curHasAction = true
                    }
                    "ttl", "disorder-ttl" -> {
                        val valStr = eqVal ?: if (i < tokens.size && !tokens[i].startsWith('-')) tokens[i++] else null
                        val n = valStr?.toIntOrNull()
                        if (n == null || n !in 0..255) {
                            return invalidResult(normalized, "ttl_range", warnings.toList())
                        }
                        if (n == 0 || n > 16) {
                            warnings.add("--$name $n clamped to ${n.coerceIn(1, 16)}")
                        }
                    }
                    "tlsminor", "tls-minor" -> {
                        val valStr = eqVal ?: if (i < tokens.size && !tokens[i].startsWith('-')) tokens[i++] else null
                        val n = valStr?.toIntOrNull()
                        if (n == null || n !in 0..4) {
                            return invalidResult(normalized, "tlsminor_range", warnings.toList())
                        }
                        curHasAction = true
                    }
                    "autottl" -> {
                        val valStr = eqVal ?: if (i < tokens.size && !tokens[i].startsWith('-')) tokens[i++] else ""
                        if (valStr.isNotEmpty() && !isValidAutoTtlSpec(valStr)) {
                            return invalidResult(normalized, "autottl:$valStr", warnings.toList())
                        }
                    }
                    "drop-sack" -> {
                        hasDropSack = true
                        curHasAction = true
                    }
                    "no-drop-sack" -> curHasAction = true
                    "drop-quic", "quic-rand" -> curHasAction = true
                    "quic-upgrade" -> Unit
                    "udp-fake" -> {
                        if (eqVal == null && i < tokens.size && !tokens[i].startsWith('-')) i++
                        curHasAction = true
                    }
                    "tlsrec" -> {
                        val pos = eqVal ?: if (i < tokens.size && isPosToken(tokens[i])) tokens[i++] else "1+s"
                        if (!isValidPosSpec(pos)) return invalidResult(normalized, "pos:$pos", warnings.toList())
                        hasTlsRec = true
                        curHasAction = true
                    }
                    "split", "multisplit", "disorder", "multidisorder" -> {
                        val pos = eqVal ?: if (i < tokens.size && isPosToken(tokens[i])) tokens[i++] else "1+s"
                        if (!isValidPosSpec(pos)) return invalidResult(normalized, "pos:$pos", warnings.toList())
                        curHasAction = true
                    }
                    "oob", "disoob" -> {
                        val pos = eqVal ?: if (i < tokens.size && isPosToken(tokens[i])) tokens[i++] else "1"
                        if (!isValidPosSpec(pos)) return invalidResult(normalized, "pos:$pos", warnings.toList())
                        hasOob = true
                        if (groupCount == 0) group0HasOob = true
                        curHasAction = true
                    }
                    "fake" -> {
                        val pos = eqVal ?: if (i < tokens.size && isPosToken(tokens[i])) tokens[i++] else "-1"
                        if (!isValidPosSpec(pos)) return invalidResult(normalized, "pos:$pos", warnings.toList())
                        hasFake = true
                        curHasAction = true
                    }
                    "chameleon" -> {
                        hasFake = true
                        curHasAction = true
                    }
                    "hostfakesplit" -> {
                        if (eqVal == null && i < tokens.size && !tokens[i].startsWith('-')) i++
                        hasFake = true
                        curHasAction = true
                    }
                    "fake-offset" -> {
                        val pos = eqVal ?: if (i < tokens.size && isPosToken(tokens[i])) tokens[i++] else "0"
                        if (!isValidPosSpec(pos)) return invalidResult(normalized, "pos:$pos", warnings.toList())
                    }
                }
                continue
            }

            if (tok.startsWith('-') && tok.length >= 2) {
                val flag = tok[1]
                val attached = tok.substring(2).trim()
                if (flag == 'S') {
                    warnings.add("-S (--md5sig) requires raw/root (skipped on non-root Android)")
                    continue
                }
                if (flag !in KNOWN_SHORT_ACTION && flag !in KNOWN_SHORT_OTHER) {
                    warnings.add("unknown flag -$flag")
                    continue
                }
                when (flag) {
                    'A' -> {
                        val trig = if (attached.isNotEmpty()) {
                            attached
                        } else if (i < tokens.size && !tokens[i].startsWith('-')) {
                            tokens[i++]
                        } else {
                            "t,r,s"
                        }
                        if (!trig.lowercase().equals("n") && !trig.lowercase().equals("none") || curHasAction) {
                            flushGroup()
                        }
                    }
                    'L' -> {
                        val v = if (attached.isNotEmpty()) attached else if (i < tokens.size && !tokens[i].startsWith('-')) tokens[i++] else ""
                        if (v.lowercase().startsWith("s")) curAutoSwap = true
                    }
                    'H' -> {
                        if (attached.isEmpty() && i < tokens.size && !tokens[i].startsWith('-')) i++
                        hasHostFilter = true
                    }
                    't' -> {
                        val valStr = if (attached.isNotEmpty()) attached else if (i < tokens.size) tokens[i++] else null
                        val n = valStr?.toIntOrNull()
                        if (n == null || n !in 0..255) {
                            return invalidResult(normalized, "ttl_range", warnings.toList())
                        }
                        if (n == 0 || n > 16) {
                            warnings.add("-t $n clamped to ${n.coerceIn(1, 16)}")
                        }
                    }
                    'm' -> {
                        val valStr = if (attached.isNotEmpty()) attached else if (i < tokens.size && !tokens[i].startsWith('-')) tokens[i++] else null
                        val n = valStr?.toIntOrNull()
                        if (n == null || n !in 0..4) {
                            return invalidResult(normalized, "tlsminor_range", warnings.toList())
                        }
                        curHasAction = true
                    }
                    'W' -> {
                        val v = if (attached.isNotEmpty()) attached else if (i < tokens.size && !tokens[i].startsWith('-')) tokens[i++] else ""
                        val colonCount = v.count { it == ':' }
                        if (!v.contains('.') && colonCount < 2) {
                            hasAnti16kb = true
                            curHasAction = true
                            checkWssizeAdaptWarning(v, warnings)
                        }
                    }
                    'a' -> {
                        if (attached.isEmpty() && i < tokens.size && !tokens[i].startsWith('-')) i++
                        curHasAction = true
                    }
                    'K' -> {
                        val v = if (attached.isNotEmpty()) attached else if (i < tokens.size && !tokens[i].startsWith('-')) tokens[i++] else ""
                        if (!isValidProtoSpec(v)) {
                            return invalidResult(normalized, "proto:$v", warnings.toList())
                        }
                    }
                    'M' -> {
                        if (attached.isEmpty() && i < tokens.size && !tokens[i].startsWith('-')) i++
                        curHasAction = true
                    }
                    'V', 'n', 'Q', 'e', 'T', 'E', 'g' -> {
                        if (attached.isEmpty() && i < tokens.size && !tokens[i].startsWith('-')) i++
                    }
                    'Y' -> {
                        hasDropSack = true
                        curHasAction = true
                    }
                    'O' -> {
                        val pos = if (attached.isNotEmpty()) attached else if (i < tokens.size && isPosToken(tokens[i])) tokens[i++] else "0"
                        if (!isValidPosSpec(pos)) return invalidResult(normalized, "pos:$pos", warnings.toList())
                    }
                    'r', 's', 'd', 'o', 'q', 'f' -> {
                        val pos = when {
                            attached.isNotEmpty() -> attached
                            i < tokens.size && isPosToken(tokens[i]) -> tokens[i++]
                            flag == 'f' -> "-1"
                            flag == 'r' || flag == 's' -> "1+s"
                            else -> "1"
                        }
                        if (!isValidPosSpec(pos)) return invalidResult(normalized, "pos:$pos", warnings.toList())
                        if (flag == 'r') hasTlsRec = true
                        if (flag == 'f') hasFake = true
                        if (flag == 'o' || flag == 'q') {
                            hasOob = true
                            if (groupCount == 0) group0HasOob = true
                        }
                        curHasAction = true
                    }
                }
                continue
            }

            warnings.add("unexpected token '$tok'")
        }

        flushGroup()
        if (groupCount == 0) {
            return invalidResult(normalized, "no_actions", warnings.toList())
        }
        if (group0HasOob) {
            warnings.add("OOB in group 1 may trigger SYN-ban on Rostelecom AS12389")
        }
        return DpiStrategyValidation(
            ok = true,
            normalizedArgs = normalized,
            groupCount = groupCount,
            hasFake = hasFake,
            hasOob = hasOob,
            hasTlsRec = hasTlsRec,
            hasAnti16kb = hasAnti16kb,
            hasDropSack = hasDropSack,
            hasHostFilter = hasHostFilter,
            hasCircular = hasCircular,
            warnings = warnings.toList(),
        )
    }

    private fun checkWssizeAdaptWarning(raw: String, warnings: MutableSet<String>) {
        val clean = raw.trim()
        if (clean.isEmpty()) return
        val parts = clean.split(':')
        val clamp = parts[0].trim().toIntOrNull() ?: return
        val restore = parts.getOrNull(1)?.trim()?.toIntOrNull() ?: 0
        if (clamp <= 30 && restore <= 32) {
            warnings.add("--wssize $clean adapted to --wssize 1024:2097152 on non-root Android")
        }
    }

    private fun invalidResult(normalized: String, err: String, warnings: List<String>) = DpiStrategyValidation(
        ok = false,
        normalizedArgs = normalized,
        groupCount = 0,
        hasFake = false,
        hasOob = false,
        hasTlsRec = false,
        warnings = warnings,
        error = err,
    )

    private fun isPosToken(raw: String): Boolean {
        val lower = raw.trim().lowercase()
        if (lower.isEmpty()) return false
        val first = lower[0]
        return first.isDigit() ||
            (first == '-' && lower.length >= 2 && lower[1].isDigit()) ||
            lower in SYMBOLIC_OFFSETS ||
            SYMBOLIC_OFFSETS.any { lower.startsWith("$it+") || lower.startsWith("$it-") }
    }

    private fun isValidPosSpec(raw: String): Boolean {
        val lower = raw.trim().lowercase()
        if (lower.isEmpty()) return false
        for (alias in SYMBOLIC_OFFSETS) {
            if (lower == alias) return true
            if (lower.startsWith("$alias+") || lower.startsWith("$alias-")) {
                return lower.substring(alias.length).toIntOrNull() != null
            }
        }
        val plusIdx = lower.indexOf('+')
        val numPart = if (plusIdx >= 0) lower.substring(0, plusIdx) else lower
        val flagsPart = if (plusIdx >= 0) lower.substring(plusIdx + 1) else ""
        val parts = numPart.split(':')
        if (parts.isEmpty() || parts.size > 3) return false
        if (parts[0].toIntOrNull() == null) return false
        if (parts.size >= 2 && parts[1].isNotEmpty() && parts[1].toIntOrNull() == null) return false
        if (parts.size == 3 && parts[2].isNotEmpty() && parts[2].toIntOrNull() == null) return false
        if (flagsPart.isNotEmpty() && flagsPart !in VALID_POS_ANCHORS) return false
        return true
    }

    private fun isValidAutoTtlSpec(raw: String): Boolean {
        val clean = raw.trim()
        if (clean.isEmpty()) return true
        val colonIdx = clean.indexOf(':')
        val deltaStr = if (colonIdx >= 0) clean.substring(0, colonIdx) else clean
        val delta = deltaStr.trim().toIntOrNull() ?: return false
        if (delta !in 0..255) return false
        if (colonIdx < 0) return true
        val rangeStr = clean.substring(colonIdx + 1).trim()
        if (rangeStr.isEmpty()) return false
        val dashIdx = rangeStr.indexOf('-')
        return if (dashIdx >= 0) {
            val lo = rangeStr.substring(0, dashIdx).trim().toIntOrNull() ?: return false
            val hi = rangeStr.substring(dashIdx + 1).trim().toIntOrNull() ?: return false
            lo in 0..255 && hi in 0..255 && lo <= hi
        } else {
            val single = rangeStr.toIntOrNull() ?: return false
            single in 0..255
        }
    }

    private fun isValidProtoSpec(raw: String): Boolean {
        val lower = raw.trim().lowercase()
        if (lower.isEmpty()) return false
        val tokens = lower.split(',', '|', '+').map { it.trim() }.filter { it.isNotEmpty() }
        if (tokens.isEmpty()) return false
        return tokens.all { tok ->
            tok in VALID_PROTO_KEYWORDS || tok.all { it in VALID_PROTO_LETTERS }
        }
    }
}
