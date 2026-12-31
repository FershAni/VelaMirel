package app.velamirel.xraylab

/** Search only what the catalog can display. Never index a share link or its connection options. */
internal object FinderIndex {
    private val words = Regex("""[\p{L}\p{N}]+""")
    // Keep Cyrillic boundaries identical on Android and the host JVM.
    private val whitelist = Regex(
        """(?<![\p{L}\p{N}])(?:бс|белые[\s_-]+списки|белый[\s_-]+список|white[\s_-]*lists?)(?![\p{L}\p{N}])""",
    )

    // These are literal labels, not estimates of where an IP address is located.
    private val countries = aliases(
        "de germany deutschland германия", "nl netherlands holland нидерланды голландия",
        "fi finland финляндия", "ru russia россия", "fr france франция", "pl poland польша",
        "gb uk britain британия великобритания", "us usa america сша америка", "ca canada канада",
        "se sweden швеция", "no norway норвегия", "dk denmark дания", "ee estonia эстония",
        "lv latvia латвия", "lt lithuania литва", "at austria австрия", "ch switzerland швейцария",
        "cz czechia чехия", "it italy италия", "es spain испания", "pt portugal португалия",
        "tr turkey türkiye турция", "kz kazakhstan казахстан", "am armenia армения",
        "ge georgia грузия", "by belarus беларусь", "ua ukraine украина", "ro romania румыния",
        "jp japan япония", "sg singapore сингапур", "hk hongkong гонконг", "kr korea корея",
        "au australia австралия", "br brazil бразилия", "il israel израиль",
    )
    private val cities = aliases(
        "amsterdam амстердам", "frankfurt франкфурт", "berlin берлин", "helsinki хельсинки",
        "moscow москва", "petersburg петербург спб", "london лондон", "paris париж",
        "stockholm стокгольм", "warsaw варшава", "riga рига", "tallinn таллин таллинн",
        "prague прага", "vienna вена", "zurich zürich цюрих", "istanbul стамбул",
        "tokyo токио", "almaty алматы", "astana астана", "madrid мадрид", "milan милан",
    )

    private fun aliases(vararg groups: String) = buildMap {
        for (group in groups) {
            val names = group.split(' ')
            for (name in names) put(name, names.first())
        }
    }

    private fun tokens(text: String) = words.findAll(whitelist.replace(text.lowercase(), "whitelist"))
        .map { it.value }.toList()

    private fun canonical(word: String) = countries[word] ?: cities[word] ?: word

    private fun matches(
        terms: List<String>, profile: Profile, hosts: List<String>, sources: List<Int>,
        labels: List<List<String>>, previewLabel: List<String>,
    ): Boolean {
        if (terms.isEmpty()) return true
        val fields = buildList {
            addAll(hosts)
            add(profile.port.toString())
            addAll(tokens(profile.protocolLabel))
            when (profile.security) {
                "shadowsocks" -> add("ss")
                "hysteria2" -> {
                    add("hy2")
                    add("hysteria2")
                }
            }
            if (profile.network == "ws") add("websocket")
            addAll(previewLabel)
            for (index in sources) addAll(labels[index])
        }
        return terms.all { term ->
            val key = canonical(term)
            // Don't match "ss" in "vless" or a country name embedded in another word.
            val partial = term.length > 2 && term !in countries && term !in cities
            fields.any { field -> key == canonical(field) || (partial && term in field) }
        }
    }

    fun list(
        overview: SubscriptionOverview, preview: FinderPreview?, query: String,
        filter: FinderFilter, report: FinderReport,
    ): List<FinderHit> {
        val owners = mutableMapOf<Profile, MutableList<Int>>()
        overview.sources.forEachIndexed { index, source ->
            for (profile in overview.profilesFor(source.id)) {
                val indices = owners.getOrPut(profile) { mutableListOf() }
                if (indices.lastOrNull() != index) indices.add(index)
            }
        }
        val terms = tokens(query).distinct()
        val labels = overview.sources.map { tokens(it.title.orEmpty() + " " + it.host.orEmpty()) }
        val previewLabel = tokens(preview?.link?.title.orEmpty())
        val seen = mutableSetOf<Profile>()
        val hits = (preview?.profiles ?: overview.profiles).mapIndexedNotNull { index, profile ->
            if (!seen.add(profile)) return@mapIndexedNotNull null
            val sources = owners[profile].orEmpty()
            val known = preview == null || sources.isNotEmpty()
            if (filter == FinderFilter.NEW && known) return@mapIndexedNotNull null
            if (filter == FinderFilter.PASSED && report.results[profile]?.passed != true) return@mapIndexedNotNull null
            val host = tokens(profile.host)
            if (!matches(terms, profile, host, sources, labels, previewLabel)) return@mapIndexedNotNull null
            val country = host.mapNotNull { countries[it] }.distinct().singleOrNull()?.uppercase()
            FinderHit(profile, index + 1, sources, known, country)
        }
        return hits.sortedWith(
            compareBy<FinderHit> {
                when (report.results[it.profile]?.passed) {
                    true -> 0
                    null -> 1
                    false -> 2
                }
            }.thenBy { report.results[it.profile]?.takeIf { check -> check.passed }?.ms },
        )
    }
}
