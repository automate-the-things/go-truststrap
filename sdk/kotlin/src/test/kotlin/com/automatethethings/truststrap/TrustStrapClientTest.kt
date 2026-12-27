package com.automatethethings.truststrap

import com.automatethethings.truststrap.config.*
import com.automatethethings.truststrap.error.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class TrustStrapClientTest {

    @Test
    fun `fetchCABundle throws NoMethodsConfiguredException when no methods enabled`() {
        val config = TrustStrapConfig()
        val client = TrustStrapClient(config)

        assertThrows<NoMethodsConfiguredException> {
            client.fetchCABundle()
        }
    }

    @Test
    fun `fetchWithMethod DANE throws when server URL blank`() {
        val config = TrustStrapConfig(
            daneEnabled = true,
            daneConfig = DANEConfig(serverUrl = "")
        )
        val client = TrustStrapClient(config)

        assertThrows<DANEException> {
            client.fetchWithMethod(BootstrapMethod.DANE)
        }
    }

    @Test
    fun `fetchWithMethod SPKI throws when server URL blank`() {
        val config = TrustStrapConfig(
            spkiEnabled = true,
            spkiConfig = SPKIConfig(serverUrl = "", spkiPinSha256 = "aa".repeat(32))
        )
        val client = TrustStrapClient(config)

        assertThrows<SPKIException> {
            client.fetchWithMethod(BootstrapMethod.SPKI)
        }
    }

    @Test
    fun `fetchWithMethod SPKI throws when pin blank`() {
        val config = TrustStrapConfig(
            spkiEnabled = true,
            spkiConfig = SPKIConfig(serverUrl = "https://example.com", spkiPinSha256 = "")
        )
        val client = TrustStrapClient(config)

        assertThrows<SPKIException> {
            client.fetchWithMethod(BootstrapMethod.SPKI)
        }
    }

    @Test
    fun `fetchWithMethod SPKI throws when pin wrong length`() {
        val config = TrustStrapConfig(
            spkiEnabled = true,
            spkiConfig = SPKIConfig(serverUrl = "https://example.com", spkiPinSha256 = "aabb")
        )
        val client = TrustStrapClient(config)

        assertThrows<ConfigException> {
            client.fetchWithMethod(BootstrapMethod.SPKI)
        }
    }

    @Test
    fun `fetchWithMethod DIRECT throws when server URL blank`() {
        val config = TrustStrapConfig(
            directEnabled = true,
            directConfig = DirectConfig(serverUrl = "")
        )
        val client = TrustStrapClient(config)

        assertThrows<DirectException> {
            client.fetchWithMethod(BootstrapMethod.DIRECT)
        }
    }

    @Test
    fun `fetchCABundle tries all enabled methods and throws BootstrapFailedException`() {
        val config = TrustStrapConfig(
            daneEnabled = true,
            directEnabled = true,
            daneConfig = DANEConfig(serverUrl = "https://nonexistent.invalid:9999"),
            directConfig = DirectConfig(serverUrl = "https://nonexistent.invalid:9999"),
            timeoutSeconds = 2
        )
        val client = TrustStrapClient(config)

        val ex = assertThrows<BootstrapFailedException> {
            client.fetchCABundle()
        }
        assertEquals(2, ex.attempts.size)
        assertEquals(BootstrapMethod.DANE, ex.attempts[0].method)
        assertEquals(BootstrapMethod.DIRECT, ex.attempts[1].method)
    }

    @Test
    fun `fetchWithMethod DANE refuses while there is no resolver`() {
        val client = TrustStrapClient(TrustStrapConfig(daneConfig = DANEConfig(serverUrl = "https://localhost:1")))

        val e = assertThrows<DANEException> { client.fetchWithMethod(BootstrapMethod.DANE) }
        assertTrue(e.reason.contains("resolver"), e.reason)
    }

    @Test
    fun `every method needs an https URL`() {
        val url = "http://localhost:1"
        val client = TrustStrapClient(
            TrustStrapConfig(
                spkiConfig = SPKIConfig(serverUrl = url, spkiPinSha256 = "aa".repeat(32)),
                directConfig = DirectConfig(serverUrl = url)
            )
        )
        for (method in listOf(BootstrapMethod.SPKI, BootstrapMethod.DIRECT)) {
            assertThrows<ConfigException> { client.fetchWithMethod(method) }
        }
    }

    @Test
    fun `constructor accepts config and does not throw`() {
        val config = TrustStrapConfig(timeoutSeconds = 5)
        @Suppress("UNUSED_VARIABLE")
        val client = TrustStrapClient(config)
        // Just verifying construction succeeds
        assertTrue(true)
    }
}
