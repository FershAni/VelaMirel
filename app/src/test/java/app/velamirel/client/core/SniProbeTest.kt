package app.velamirel.client.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SniProbeTest {
    // Field layout from vela-tun/src/warp_dns_tcp.rs, probe_masque_dns.
    private val reply = "connected dns=reply dns_ms=47 fin=after_reply fin_sent=true " +
        "rst=false peer_fin=false rx_bytes=81 h2_bytes=159"

    @Test fun usesOnlyTheDnsMeasurementEvenIfFinalFinCleanupTimesOut() {
        assertEquals(47, SniProbe.confirmedMs(reply))
        assertEquals(47, SniProbe.confirmedMs(reply.replace("fin=after_reply fin_sent=true", "fin=timeout fin_sent=false")))
        assertEquals(31, SniProbe.confirmedMs("connected dns_ms=31 dns=reply"))
    }

    @Test fun anExplicitSubMillisecondReplyIsDistinctFromMissingTiming() {
        assertEquals(1, SniProbe.confirmedMs("connected dns=reply dns_ms=0"))
        assertNull(SniProbe.confirmedMs("connected dns=reply"))
        assertNull(SniProbe.confirmedMs("connected dns=reply dns_ms="))
    }

    @Test fun handshakeAndTlsErrorsAreNotProofOfDns() {
        for (status in listOf(
            "", "connected", "connected dns_ms=47", "connected dns=missing_address", "connected dns=unavailable",
            "connected dns=invalid_query", "server_pin_mismatch", "server_cert_rejected", "tls_failed",
            "access_denied", "client_auth_missing", "network_changed", "native_probe_failed",
        )) assertNull(status, SniProbe.confirmedMs(status))
    }

    @Test fun elapsedTimeAndReceivedBytesCannotTurnDnsFailuresIntoReplies() {
        for (error in listOf(
            "dns_error", "peer_eof", "no_reply", "premature_fin", "send_error", "tunnel_closed", "timeout",
        )) assertNull(error, SniProbe.confirmedMs(reply.replace("dns=reply", "dns=$error")))
    }

    @Test fun rejectsLookalikeStatusesAndFields() {
        for (response in listOf(
            "disconnected dns=reply dns_ms=47", "connected_fake dns=reply dns_ms=47", "tls_failed $reply",
            "server_pin_mismatch dns=reply dns_ms=47", "connected fake_dns=reply dns_ms=47",
            "connected dns=reply_pending dns_ms=47", "connected dns=reply fake_dns_ms=47",
            "connected dns=reply dns_ms=47ms", "connected dns=reply dns_ms=47=0",
        )) assertNull(response, SniProbe.confirmedMs(response))
    }

    @Test fun repeatedProofFieldsAreAmbiguousEvenWhenTheyAgree() {
        for (field in listOf("dns=reply", "dns=no_reply", "dns_ms=47", "dns_ms=5", "dns_ms=")) {
            assertNull(field, SniProbe.confirmedMs("$reply $field"))
            assertNull(field, SniProbe.confirmedMs("connected $field dns=reply dns_ms=47"))
        }
    }

    @Test fun rejectsSignedFractionalNonAsciiAndOverflowingTimes() {
        for (value in listOf("-1", "+1", "1.5", "1e2", "\u0664\u0667", "2147483648", "9".repeat(80))) {
            assertNull(value, SniProbe.confirmedMs("connected dns=reply dns_ms=$value"))
        }
    }
}
