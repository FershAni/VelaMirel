package app.velamirel.client.dpi

import app.velamirel.client.core.CustomStrategyProbeResult
import app.velamirel.client.core.DomainProbeItem
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DpiStrategyCatalogTest {

    @Test
    fun allTenBuiltInTemplatesPassValidationCleanly() {
        assertEquals(10, DpiStrategyCatalog.BUILT_IN_TEMPLATES.size)
        for (tpl in DpiStrategyCatalog.BUILT_IN_TEMPLATES) {
            val res = DpiStrategyCatalog.validateByeDpiStrategy(tpl.args)
            assertTrue("template ${tpl.id} failed: ${res.error}", res.ok)
            assertTrue("template ${tpl.id} must have >=1 group", res.groupCount >= 1)
            val unexpectedWarnings = if (tpl.id == "mobile_disoob_rescue") {
                res.warnings.filterNot { it.contains("Rostelecom AS12389") }
            } else {
                res.warnings
            }
            assertTrue(
                "template ${tpl.id} unexpected warnings: $unexpectedWarnings",
                unexpectedWarnings.isEmpty(),
            )
        }
    }

    @Test
    fun validatesMultiGroupCascadeAndWarnsOnUnsupportedRootFlags() {
        val multi = DpiStrategyCatalog.validateByeDpiStrategy(
            "-s1 -o1 -Ar -o1 -At -f-1 -r1+s -As -s1 -o1+s -s-1",
        )
        assertTrue(multi.ok)
        assertEquals(4, multi.groupCount)
        assertTrue(multi.hasFake)
        assertTrue(multi.hasOob)
        assertTrue(multi.hasTlsRec)
        assertTrue(multi.warnings.any { it.contains("Rostelecom") })

        val warned = DpiStrategyCatalog.validateByeDpiStrategy(
            "-f-1 -r1+s --autottl 2:3-4 -n www.google.com -S --seqovl 2 --wssize 1:6 --circular -Ls",
        )
        assertTrue(warned.ok)
        assertEquals(1, warned.groupCount)
        assertTrue(warned.hasAnti16kb)
        assertTrue(warned.hasCircular)
        assertTrue(warned.warnings.any { it.contains("-S") })
        assertTrue(warned.warnings.any { it.contains("--seqovl") })
        assertTrue(warned.warnings.any { it.contains("1024:2097152") })
        assertTrue(warned.warnings.any { it.contains("conflicts with -Ls") })
    }

    @Test
    fun validatesHostPortFiltersAndSmartSnippetInsertion() {
        val scoped = DpiStrategyCatalog.validateByeDpiStrategy(
            "-H googlevideo.com -V443 --payload tls_client_hello -r1+s -s0+sm --wssize 1024:2097152 -Y --rcvbuf 512:262144 --mss 216 -Mh,d,r,e --methodeol --drop-quic --quic-rand -a4",
        )
        assertTrue(scoped.ok)
        assertEquals(1, scoped.groupCount)
        assertTrue(scoped.hasHostFilter)
        assertTrue(scoped.hasAnti16kb)
        assertTrue(scoped.hasDropSack)
        assertTrue(scoped.warnings.isEmpty())

        val posChip = DpiStrategyCatalog.CATEGORIZED_SNIPPETS.first { it.label == "+sm" }
        assertEquals("-s0+sm", DpiStrategyCatalog.insertSnippetSmart("-s0", posChip))
        val splitChip = DpiStrategyCatalog.CATEGORIZED_SNIPPETS.first { it.label == "-r1+s" }
        assertEquals("-s0+sm -r1+s", DpiStrategyCatalog.insertSnippetSmart("-s0+sm", splitChip))
    }

    @Test
    fun rejectsEmptyInvalidTtlAndActionlessStrings() {
        assertFalse(DpiStrategyCatalog.validateByeDpiStrategy("   ").ok)
        val badTtl = DpiStrategyCatalog.validateByeDpiStrategy("-f-1 --ttl 300")
        assertFalse(badTtl.ok)
        assertEquals("ttl_range", badTtl.error)
        val clampedTtl = DpiStrategyCatalog.validateByeDpiStrategy("-f-1 --ttl 99")
        assertTrue(clampedTtl.ok)
        assertTrue(clampedTtl.warnings.isNotEmpty())
        assertFalse(DpiStrategyCatalog.validateByeDpiStrategy("-n www.google.com").ok)
    }

    @Test
    fun validatesByeByeDpiFlagsTlsMinorPlaceholdersAndAnchors() {
        val cases = listOf(
            "-r1+s -m1 -s0+sm",
            "-m3 -f-1 -n {sni} -Qr -At,r,s,c -s3:5:2+sm -d3:5:3+s",
            "-f1+nm -q5+hm -t5",
            "-f-200 -r-5+se -a2 -O1",
            "-d1 -s0+sd -r1+sl --disorder-ttl 2 -t8",
            "-q3+h -d2:5:2+h",
        )
        for (raw in cases) {
            val res = DpiStrategyCatalog.validateByeDpiStrategy(raw)
            assertTrue("expected valid for '$raw': ${res.error}", res.ok)
            val unexpectedWarnings = if (res.hasOob) {
                res.warnings.filterNot { it.contains("Rostelecom AS12389") }
            } else {
                res.warnings
            }
            assertTrue(
                "unexpected warnings for '$raw': $unexpectedWarnings",
                unexpectedWarnings.isEmpty(),
            )
            assertFalse("placeholder {sni} must be replaced in '$raw'", res.normalizedArgs.contains("{sni}"))
        }
        val replaced = DpiStrategyCatalog.validateByeDpiStrategy("-m3 -f-1 -n {sni} -Qr")
        assertTrue(replaced.normalizedArgs.contains("www.google.com"))

        val badMinor = DpiStrategyCatalog.validateByeDpiStrategy("-m9 -r1+s")
        assertFalse(badMinor.ok)
        assertEquals("tlsminor_range", badMinor.error)

        val badDisorderTtl = DpiStrategyCatalog.validateByeDpiStrategy("--disorder-ttl 300 -d1")
        assertFalse(badDisorderTtl.ok)
        assertEquals("ttl_range", badDisorderTtl.error)

        val clampedDisorderTtl = DpiStrategyCatalog.validateByeDpiStrategy("--disorder-ttl 99 -d1")
        assertTrue(clampedDisorderTtl.ok)
        assertTrue(clampedDisorderTtl.warnings.isNotEmpty())
    }

    @Test
    fun parsesPlainListDeduplicatesSubstitutesSniAndSkipsComments() {
        val raw = """
            # ByeByeDPI sample list
            // comment line

            -r1+s -m1 -s0+sm
            -r1+s -m1 -s0+sm
            -m3 -f-1 -n {sni} -Qr -At,r,s,c -s3:5:2+sm -d3:5:3+s
            -s1 -o1 -S
            not-a-valid-action --ttl 99
            Named Entry | -d1 -s0+sm
        """.trimIndent()
        val entries = RemoteStrategyCatalog.parseCatalogText(raw)
        assertEquals(4, entries.size)
        assertEquals("#1", entries[0].name)
        assertEquals("-r1+s -m1 -s0+sm", entries[0].args)
        assertTrue(entries[1].args.contains("www.google.com"))
        assertTrue(entries[2].validation.warnings.any { it.contains("-S") })
        assertEquals("Named Entry", entries[3].name)
        assertEquals("-d1 -s0+sm", entries[3].args)
    }

    @Test
    fun parsesJsonCatalogBothStringArrayAndObjectArray() {
        val arrJson = """["-r1+s -s0+sm", "-d1 -n {sni} -f-1", "-d1 -n {sni} -f-1"]"""
        val arrEntries = RemoteStrategyCatalog.parseCatalogText(arrJson)
        assertEquals(2, arrEntries.size)
        assertTrue(arrEntries[1].args.contains("www.google.com"))

        val objJson = """{"strategies":[{"name":"Custom 1","args":"-d1 -n {sni} -f-1"}]}"""
        val objEntries = RemoteStrategyCatalog.parseCatalogText(objJson)
        assertEquals(1, objEntries.size)
        assertEquals("Custom 1", objEntries[0].name)
        assertEquals("-d1 -n www.google.com -f-1", objEntries[0].args)
    }

    @Test
    fun sortsBatchResultsPqFastestFirstThenTlsThenActiveThenPendingThenFailed() {
        val entries = RemoteStrategyCatalog.parseCatalogText(
            """
            -r1+s -s1
            -r1+s -s2
            -r1+s -s3
            -r1+s -s4
            -r1+s -s5
            -r1+s -s6
            """.trimIndent()
        )
        val unsorted = listOf(
            BatchStrategyTestState(entries[0], BatchTestStatus.FAILED),
            BatchStrategyTestState(entries[1], BatchTestStatus.PENDING),
            BatchStrategyTestState(entries[2], BatchTestStatus.TESTING),
            BatchStrategyTestState(
                entries[3],
                BatchTestStatus.OK_TLS,
                CustomStrategyProbeResult(ok = true, pqTlsOk = false, handshakeMs = 90),
            ),
            BatchStrategyTestState(
                entries[4],
                BatchTestStatus.OK_PQ,
                CustomStrategyProbeResult(ok = true, pqTlsOk = true, handshakeMs = 240),
            ),
            BatchStrategyTestState(
                entries[5],
                BatchTestStatus.OK_PQ,
                CustomStrategyProbeResult(ok = true, pqTlsOk = true, handshakeMs = 110),
            ),
        )
        val sorted = RemoteStrategyCatalog.sortBatchResults(unsorted)
        assertEquals(
            listOf(entries[5].id, entries[4].id, entries[3].id, entries[2].id, entries[1].id, entries[0].id),
            sorted.map { it.entry.id },
        )
    }

    @Test
    fun enforcesStrictHttpsCustomUrls() {
        assertEquals("", RemoteStrategyCatalog.validateCustomUrl("   "))
        assertEquals(
            "https://example.com/list.txt",
            RemoteStrategyCatalog.validateCustomUrl("  https://example.com/list.txt  "),
        )
        assertNull(RemoteStrategyCatalog.validateCustomUrl("http://example.com/list.txt"))
        assertNull(RemoteStrategyCatalog.validateCustomUrl("file:///etc/hosts"))
        assertNull(RemoteStrategyCatalog.validateCustomUrl("not a url"))
    }

    @Test
    fun ranksCleanOobFreeWinnersStrictlyAboveFasterOobStrategies() {
        val entries = RemoteStrategyCatalog.parseCatalogText(
            """
            -o1 -r-5+se -a1
            -r1+s -s0+sm
            -q1 -t1 -r1+s
            -d1 -s0+sm
            """.trimIndent()
        )
        val unsorted = listOf(
            BatchStrategyTestState(
                entries[0],
                BatchTestStatus.OK_PQ,
                CustomStrategyProbeResult(ok = true, pqTlsOk = true, handshakeMs = 90),
            ),
            BatchStrategyTestState(
                entries[1],
                BatchTestStatus.OK_PQ,
                CustomStrategyProbeResult(ok = true, pqTlsOk = true, handshakeMs = 220),
            ),
            BatchStrategyTestState(
                entries[2],
                BatchTestStatus.OK_TLS,
                CustomStrategyProbeResult(ok = true, pqTlsOk = false, handshakeMs = 70),
            ),
            BatchStrategyTestState(
                entries[3],
                BatchTestStatus.OK_TLS,
                CustomStrategyProbeResult(ok = true, pqTlsOk = false, handshakeMs = 310),
            ),
        )
        val sorted = RemoteStrategyCatalog.sortBatchResults(unsorted)
        assertEquals(
            listOf(entries[1].id, entries[0].id, entries[3].id, entries[2].id),
            sorted.map { it.entry.id },
        )
    }

    @Test
    fun parsesCustomDomainsDeduplicatesAndCapsAtTwenty() {
        val raw = """
            https://WWW.YouTube.com/watch?v=123
            http://discord.com:443/app
            www.youtube.com.
            not_a_domain
            a..b.com
            x
            ${(1..25).joinToString("\n") { "rr$it---sn-abc.googlevideo.com" }}
        """.trimIndent()
        val parsed = RemoteStrategyCatalog.parseCustomDomainsText(raw)
        assertEquals(RemoteStrategyCatalog.MAX_PROBE_DOMAINS, parsed.size)
        assertEquals("www.youtube.com", parsed[0])
        assertEquals("discord.com", parsed[1])
        assertFalse(parsed.contains("not_a_domain"))
        assertFalse(parsed.contains("a..b.com"))

        assertTrue(RemoteStrategyCatalog.domainsForProfile(StrategyProbeProfile.FAST, raw).isEmpty())
        assertEquals(10, RemoteStrategyCatalog.domainsForProfile(StrategyProbeProfile.YOUTUBE, "").size)
        assertEquals(14, RemoteStrategyCatalog.domainsForProfile(StrategyProbeProfile.FULL, "").size)
        assertEquals(
            RemoteStrategyCatalog.YOUTUBE_PROBE_DOMAINS,
            RemoteStrategyCatalog.domainsForProfile(StrategyProbeProfile.CUSTOM, "   "),
        )
    }

    @Test
    fun sortsByDomainPassRatioWithinTierAndFormatsReport() {
        val entries = RemoteStrategyCatalog.parseCatalogText(
            """
            -r1+s -s0+sm
            -r1+s -s0+s
            -o1 -r1+s
            """.trimIndent()
        )
        val resLow = CustomStrategyProbeResult(
            ok = true,
            pqTlsOk = true,
            handshakeMs = 90,
            domainsPassed = 7,
            domainsTotal = 10,
            domains = listOf(
                DomainProbeItem("www.youtube.com", ok = true, pqOk = true, rttMs = 90),
                DomainProbeItem("redirector.googlevideo.com", ok = false, pqOk = false, error = "blackhole"),
            ),
        )
        val resHigh = CustomStrategyProbeResult(
            ok = true,
            pqTlsOk = true,
            handshakeMs = 210,
            domainsPassed = 10,
            domainsTotal = 10,
        )
        val resOob = CustomStrategyProbeResult(
            ok = true,
            pqTlsOk = true,
            handshakeMs = 50,
            domainsPassed = 10,
            domainsTotal = 10,
        )
        val unsorted = listOf(
            BatchStrategyTestState(entries[0], BatchTestStatus.OK_PQ, resLow),
            BatchStrategyTestState(entries[1], BatchTestStatus.OK_PQ, resHigh),
            BatchStrategyTestState(entries[2], BatchTestStatus.OK_PQ, resOob),
        )
        val sorted = RemoteStrategyCatalog.sortBatchResults(unsorted)
        assertEquals(
            listOf(entries[1].id, entries[0].id, entries[2].id),
            sorted.map { it.entry.id },
        )

        val report = RemoteStrategyCatalog.formatDomainProbeReport("ByeByeDPI #1", entries[0].args, resLow)
        assertTrue(report.contains("7/10 (70%)"))
        assertTrue(report.contains("www.youtube.com  1/1 · 90 ms"))
        assertTrue(report.contains("redirector.googlevideo.com  0/1 (blackhole)"))
    }

    @Test
    fun rejectsInvalidAnchorAutottlProtoAndAcceptsModHttpAndWarnsSingleGroupOob() {
        val badAnchor = DpiStrategyCatalog.validateByeDpiStrategy("-r1+bogus")
        assertFalse(badAnchor.ok)

        val badAutoTtl = DpiStrategyCatalog.validateByeDpiStrategy("-f-1 --autottl abc")
        assertFalse(badAutoTtl.ok)

        val badProto = DpiStrategyCatalog.validateByeDpiStrategy("-K bogus_proto -r1+s")
        assertFalse(badProto.ok)

        val modHttpOnly = DpiStrategyCatalog.validateByeDpiStrategy("-Mh,d")
        assertTrue("expected -M/--mod-http to count as action: ${modHttpOnly.error}", modHttpOnly.ok)

        val singleOob = DpiStrategyCatalog.validateByeDpiStrategy("-o1 -r1+s")
        assertTrue(singleOob.ok)
        assertTrue(singleOob.hasOob)
        assertTrue(
            "expected OOB warning even for 1-group strategy: ${singleOob.warnings}",
            singleOob.warnings.any { it.contains("Rostelecom") },
        )
    }
}
