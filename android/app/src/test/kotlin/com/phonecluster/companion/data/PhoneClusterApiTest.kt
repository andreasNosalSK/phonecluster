package com.phonecluster.companion.data

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetSocketAddress

class PhoneClusterApiTest {
    private lateinit var server: HttpServer
    private lateinit var baseUrl: String
    private val api = PhoneClusterApi()

    private var lastAuthHeader: String? = null
    private var lastClientHeader: String? = null
    private var lastContentType: String? = null
    private var lastOriginHeader: String? = null
    private var lastSecFetchSite: String? = null
    private var lastBody: String = ""

    @Before
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/live") { ex ->
            captureHeaders(ex.requestHeaders)
            val payload = """
                {
                  "summary": {
                    "cluster_name": "Test Cluster",
                    "nodes_online": 1,
                    "nodes_total": 1,
                    "nodes": [{"id": "phone-1", "tier": 3, "role": "worker", "online": true, "ready_for_jobs": true}]
                  }
                }
            """.trimIndent().toByteArray()
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.responseHeaders.add("X-PhoneCluster-Sample-Age", "0.275")
            ex.sendResponseHeaders(200, payload.size.toLong())
            ex.responseBody.use { it.write(payload) }
        }
        server.createContext("/api/nodes/cordon") { ex ->
            captureHeaders(ex.requestHeaders)
            lastBody = ex.requestBody.readBytes().toString(Charsets.UTF_8)
            val payload = """{"ok": true}""".toByteArray()
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, payload.size.toLong())
            ex.responseBody.use { it.write(payload) }
        }
        server.createContext("/api/nodes/no-battery") { ex ->
            captureHeaders(ex.requestHeaders)
            lastBody = ex.requestBody.readBytes().toString(Charsets.UTF_8)
            val payload = """{"ok": true}""".toByteArray()
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, payload.size.toLong())
            ex.responseBody.use { it.write(payload) }
        }
        server.createContext("/api/apps/upgrade") { ex ->
            captureHeaders(ex.requestHeaders)
            lastBody = ex.requestBody.readBytes().toString(Charsets.UTF_8)
            val payload = """{"started": true, "app": "pihole"}""".toByteArray()
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(202, payload.size.toLong())
            ex.responseBody.use { it.write(payload) }
        }
        server.createContext("/api/selftest") { ex ->
            captureHeaders(ex.requestHeaders)
            if (ex.requestMethod == "POST") {
                lastBody = ex.requestBody.readBytes().toString(Charsets.UTF_8)
            }
            val payload = """{"running": true, "dry_run": true, "passed": 0, "failed": 0, "skipped": 0, "steps": []}""".toByteArray()
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(202, payload.size.toLong())
            ex.responseBody.use { it.write(payload) }
        }
        server.createContext("/api/storage/volumes") { ex ->
            val payload = """{"error": "not found"}""".toByteArray()
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(404, payload.size.toLong())
            ex.responseBody.use { it.write(payload) }
        }
        server.createContext("/api/auth/verify") { ex ->
            val auth = ex.requestHeaders.getFirst("Authorization")
            if (auth == "Bearer valid-tok") {
                val payload = """{"valid": true}""".toByteArray()
                ex.sendResponseHeaders(200, payload.size.toLong())
                ex.responseBody.use { it.write(payload) }
            } else if (auth == "Bearer rate-limited") {
                val payload = """{"error": "too many failed auth attempts", "retry_after_sec": 45}""".toByteArray()
                ex.sendResponseHeaders(429, payload.size.toLong())
                ex.responseBody.use { it.write(payload) }
            } else {
                val payload = """{"error": "unauthorized"}""".toByteArray()
                ex.sendResponseHeaders(401, payload.size.toLong())
                ex.responseBody.use { it.write(payload) }
            }
        }
        server.start()
        baseUrl = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun tearDown() {
        server.stop(0)
    }

    private fun captureHeaders(headers: com.sun.net.httpserver.Headers) {
        lastAuthHeader = headers.getFirst("Authorization")
        lastClientHeader = headers.getFirst(PhoneClusterApi.CLIENT_HEADER_NAME)
        lastContentType = headers.getFirst("Content-Type")
        lastOriginHeader = headers.getFirst("Origin")
        lastSecFetchSite = headers.getFirst("Sec-Fetch-Site")
    }

    @Test
    fun getLiveSendsBearerTokenAndParsesSampleAgeHeader() = runTest {
        val result = api.getLive(baseUrl, "secret-token")
        assertTrue(result is ApiResult.Success)
        val snap = (result as ApiResult.Success).data
        assertEquals("Test Cluster", snap.clusterName)
        assertEquals(0.275, snap.sampleAgeSec!!, 0.0001)
        assertEquals("Bearer secret-token", lastAuthHeader)
        assertNull(lastOriginHeader)
        assertNull(lastSecFetchSite)
    }

    @Test
    fun postCordonSendsJsonClientHeaderAndBearerWithoutCrossSiteHeaders() = runTest {
        val result = api.setNodeCordon(baseUrl, "secret-token", "phone-1", true, "maintenance")
        assertTrue(result is ApiResult.Success)
        assertEquals("Bearer secret-token", lastAuthHeader)
        assertEquals(PhoneClusterApi.CLIENT_HEADER_VALUE, lastClientHeader)
        assertTrue(lastContentType?.startsWith("application/json") == true)
        assertNull(lastOriginHeader)
        assertNull(lastSecFetchSite)

        val bodyObj = JSONObject(lastBody)
        assertEquals("phone-1", bodyObj.getString("node_id"))
        assertEquals(true, bodyObj.getBoolean("cordoned"))
        assertEquals("maintenance", bodyObj.getString("reason"))
    }

    @Test
    fun optionalEndpointReturning404MapsCleanlyToNotFound() = runTest {
        val result = api.getStorageVolumes(baseUrl, "secret-token")
        assertTrue(result is ApiResult.NotFound)
    }

    @Test
    fun verifyAuthDistinguishesValidUnauthorizedAndRateLimited() = runTest {
        val ok = api.verifyAuth(baseUrl, "valid-tok")
        assertTrue(ok is ApiResult.Success)

        val bad = api.verifyAuth(baseUrl, "wrong-tok")
        assertTrue(bad is ApiResult.Unauthorized)

        val limited = api.verifyAuth(baseUrl, "rate-limited")
        assertTrue(limited is ApiResult.Unauthorized)
        assertEquals(45, (limited as ApiResult.Unauthorized).retryAfterSec)
    }

    @Test
    fun postNoBatteryUpgradeAndSelfTestSendExactPayloads() = runTest {
        val nb = api.setNodeNoBattery(baseUrl, "secret-token", "phone-1", true)
        assertTrue(nb is ApiResult.Success)
        val nbObj = JSONObject(lastBody)
        assertEquals("phone-1", nbObj.getString("node_id"))
        assertEquals(true, nbObj.getBoolean("no_battery"))

        val up = api.upgradeApp(baseUrl, "secret-token", "pihole", dryRun = false)
        assertTrue(up is ApiResult.Success)
        val upObj = JSONObject(lastBody)
        assertEquals("pihole", upObj.getString("app"))
        assertEquals(false, upObj.getBoolean("dry_run"))

        val st = api.runSelfTest(baseUrl, "secret-token", dryRun = true)
        assertTrue(st is ApiResult.Success)
        assertTrue((st as ApiResult.Success).data.running)
        assertEquals(true, JSONObject(lastBody).getBoolean("dry_run"))
    }

    @Test
    fun rejectsMalformedUrlBeforeNetworkCall() = runTest {
        val res = api.getAuthStatus("http://user:pass@127.0.0.1:8080")
        assertTrue(res is ApiResult.Error)
        assertTrue((res as ApiResult.Error).message.contains("credentials"))
    }
}
