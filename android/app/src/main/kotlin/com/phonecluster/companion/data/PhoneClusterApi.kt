package com.phonecluster.companion.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLEncoder

sealed class ApiResult<out T> {
    data class Success<T>(val data: T, val statusCode: Int = 200) : ApiResult<T>()
    data class NotFound(val message: String) : ApiResult<Nothing>()
    data class Unauthorized(val message: String, val retryAfterSec: Int? = null) : ApiResult<Nothing>()
    data class Forbidden(val message: String) : ApiResult<Nothing>()
    data class Error(val message: String, val statusCode: Int? = null) : ApiResult<Nothing>()
}

private data class RawHttpResponse(
    val statusCode: Int,
    val body: String,
    val headers: Map<String, String>,
)

/**
 * Lightweight PhoneCluster Master REST API client built exclusively on java.net.HttpURLConnection
 * and org.json on Dispatchers.IO.
 *
 * Security & compatibility properties:
 * - Validates Master base URL before every request via [UrlValidator]
 * - Never follows cross-origin redirects automatically (prevents Bearer token leakage)
 * - Sends Authorization: Bearer <token> on authenticated calls and Content-Type: application/json
 *   + X-PhoneCluster-Client: android-companion on POST calls (cleanly satisfies Master CSRF checks)
 * - Gracefully handles HTTP 404 on optional newer Master endpoints
 */
class PhoneClusterApi(
    private val connectTimeoutMs: Int = 8_000,
    private val defaultReadTimeoutMs: Int = 15_000,
    private val actionReadTimeoutMs: Int = 35_000,
) {
    companion object {
        const val CLIENT_HEADER_NAME = "X-PhoneCluster-Client"
        const val CLIENT_HEADER_VALUE = "android-companion"
        const val SAMPLE_AGE_HEADER = "x-phonecluster-sample-age"
        private const val MAX_RESPONSE_BYTES = 12 * 1024 * 1024 // 12 MiB cap (full catalog fits easily)
    }

    suspend fun getAuthStatus(baseUrl: String): ApiResult<AuthStatus> =
        executeJson(baseUrl, "GET", "/api/auth/status", token = null) { resp ->
            ApiParsers.parseAuthStatus(resp.body)
        }

    suspend fun verifyAuth(baseUrl: String, token: String): ApiResult<AuthVerifyResult> {
        val getResult = executeJson(baseUrl, "GET", "/api/auth/verify", token = token) { resp ->
            ApiParsers.parseAuthVerify(resp.body)
        }
        // Real PhoneCluster Master implements GET /api/auth/verify; fall back to POST only if a server replies 405.
        if (getResult is ApiResult.Error && getResult.statusCode == HttpURLConnection.HTTP_BAD_METHOD) {
            return executeJson(baseUrl, "POST", "/api/auth/verify", token = token, body = JSONObject()) { resp ->
                ApiParsers.parseAuthVerify(resp.body)
            }
        }
        return getResult
    }

    suspend fun getLive(baseUrl: String, token: String?, fresh: Boolean = false): ApiResult<LiveSnapshot> {
        val path = if (fresh) "/api/live?fresh=1" else "/api/live"
        return executeJson(baseUrl, "GET", path, token = token) { resp ->
            ApiParsers.parseLiveSnapshot(resp.body, sampleAgeHeader = resp.headers[SAMPLE_AGE_HEADER])
        }
    }

    suspend fun getAttention(baseUrl: String, token: String): ApiResult<List<AttentionItem>> =
        executeJson(baseUrl, "GET", "/api/attention", token = token) { resp ->
            ApiParsers.parseAttention(resp.body)
        }

    suspend fun getPower(baseUrl: String, token: String): ApiResult<PowerReport> =
        executeJson(baseUrl, "GET", "/api/power", token = token) { resp ->
            ApiParsers.parsePowerReport(resp.body)
        }

    suspend fun getDeployedApps(baseUrl: String, token: String): ApiResult<List<DeployedApp>> =
        executeJson(baseUrl, "GET", "/api/apps/deployed", token = token) { resp ->
            ApiParsers.parseDeployedApps(resp.body)
        }

    suspend fun getAppUpgrades(baseUrl: String, token: String): ApiResult<List<AppUpgradeInfo>> =
        executeJson(baseUrl, "GET", "/api/apps/upgrades", token = token) { resp ->
            ApiParsers.parseAppUpgrades(resp.body)
        }

    suspend fun getAppCatalog(baseUrl: String, token: String): ApiResult<List<CatalogProfile>> =
        executeJson(baseUrl, "GET", "/api/apps/catalog", token = token, readTimeoutMs = actionReadTimeoutMs) { resp ->
            ApiParsers.parseCatalog(resp.body)
        }

    suspend fun appAction(
        baseUrl: String,
        token: String,
        name: String,
        action: String,
        nodeId: String? = null,
    ): ApiResult<String> {
        val payload = JSONObject().apply {
            put("name", name)
            put("action", action)
            if (!nodeId.isNullOrBlank()) put("node_id", nodeId)
        }
        return executeJson(
            baseUrl,
            "POST",
            "/api/apps/action",
            token = token,
            body = payload,
            readTimeoutMs = actionReadTimeoutMs,
        ) { resp ->
            val obj = JSONObject(resp.body)
            obj.optString("message").ifBlank { "$action sent for $name" }
        }
    }

    suspend fun deployApp(
        baseUrl: String,
        token: String,
        name: String,
        nodeId: String? = null,
        expose: Boolean = true,
    ): ApiResult<String> {
        val payload = JSONObject().apply {
            put("name", name)
            put("expose", expose)
            if (!nodeId.isNullOrBlank()) put("node_id", nodeId)
        }
        return executeJson(
            baseUrl,
            "POST",
            "/api/apps/deploy",
            token = token,
            body = payload,
            readTimeoutMs = actionReadTimeoutMs,
        ) { resp ->
            val obj = JSONObject(resp.body)
            val placed = obj.optString("node_id")
            if (placed.isNotBlank()) "Deployed $name on $placed" else "Deployed $name"
        }
    }

    suspend fun upgradeApp(
        baseUrl: String,
        token: String,
        app: String,
        dryRun: Boolean = false,
    ): ApiResult<String> {
        val payload = JSONObject().apply {
            put("app", app)
            put("dry_run", dryRun)
        }
        return executeJson(
            baseUrl,
            "POST",
            "/api/apps/upgrade",
            token = token,
            body = payload,
            readTimeoutMs = actionReadTimeoutMs,
        ) { resp ->
            val obj = JSONObject(resp.body)
            if (obj.optBoolean("started", false)) {
                "Upgrade started for $app"
            } else {
                obj.optString("message").ifBlank { "Upgrade requested for $app" }
            }
        }
    }

    suspend fun setNodeCordon(
        baseUrl: String,
        token: String,
        nodeId: String,
        cordoned: Boolean,
        reason: String = "",
    ): ApiResult<String> {
        val payload = JSONObject().apply {
            put("node_id", nodeId)
            put("cordoned", cordoned)
            if (reason.isNotBlank()) put("reason", reason)
        }
        return executeJson(baseUrl, "POST", "/api/nodes/cordon", token = token, body = payload) {
            if (cordoned) "Cordoned $nodeId" else "Uncordoned $nodeId"
        }
    }

    suspend fun setNodeNoBattery(
        baseUrl: String,
        token: String,
        nodeId: String,
        noBattery: Boolean,
    ): ApiResult<String> {
        val payload = JSONObject().apply {
            put("node_id", nodeId)
            put("no_battery", noBattery)
        }
        return executeJson(baseUrl, "POST", "/api/nodes/no-battery", token = token, body = payload) {
            if (noBattery) "Marked $nodeId as no-battery" else "Marked $nodeId as battery-equipped"
        }
    }

    suspend fun getStorageVolumes(baseUrl: String, token: String): ApiResult<VolumeUsageReport> =
        executeJson(baseUrl, "GET", "/api/storage/volumes", token = token) { resp ->
            ApiParsers.parseVolumeUsage(resp.body)
        }

    suspend fun getSelfTest(baseUrl: String, token: String): ApiResult<SelfTestReport> =
        executeJson(baseUrl, "GET", "/api/selftest", token = token) { resp ->
            ApiParsers.parseSelfTest(resp.body)
        }

    suspend fun runSelfTest(
        baseUrl: String,
        token: String,
        dryRun: Boolean,
        nodeId: String? = null,
    ): ApiResult<SelfTestReport> {
        val payload = JSONObject().apply {
            put("dry_run", dryRun)
            if (!nodeId.isNullOrBlank()) put("node", nodeId)
        }
        return executeJson(
            baseUrl,
            "POST",
            "/api/selftest",
            token = token,
            body = payload,
            readTimeoutMs = actionReadTimeoutMs,
        ) { resp ->
            ApiParsers.parseSelfTest(resp.body)
        }
    }

    suspend fun getReliability(baseUrl: String, token: String): ApiResult<ReliabilityReport> =
        executeJson(baseUrl, "GET", "/api/reliability", token = token) { resp ->
            ApiParsers.parseReliability(resp.body)
        }

    suspend fun getRecentLogs(
        baseUrl: String,
        token: String,
        tail: Int = 80,
        limit: Int = 120,
        level: String? = null,
    ): ApiResult<List<LogEntry>> {
        val params = buildList {
            add("tail=${tail.coerceIn(1, 500)}")
            add("limit=${limit.coerceIn(1, 500)}")
            if (!level.isNullOrBlank() && level.lowercase() != "all") {
                add("level=${URLEncoder.encode(level.lowercase(), "UTF-8")}")
            }
        }.joinToString("&")
        return executeJson(baseUrl, "GET", "/api/logs/recent?$params", token = token) { resp ->
            ApiParsers.parseRecentLogs(resp.body)
        }
    }

    private suspend fun <T> executeJson(
        baseUrl: String,
        method: String,
        path: String,
        token: String?,
        body: JSONObject? = null,
        readTimeoutMs: Int = defaultReadTimeoutMs,
        parser: (RawHttpResponse) -> T,
    ): ApiResult<T> = withContext(Dispatchers.IO) {
        val validated = when (val v = UrlValidator.validate(baseUrl)) {
            is UrlValidationResult.Invalid -> return@withContext ApiResult.Error(v.reason)
            is UrlValidationResult.Valid -> v.normalizedUrl
        }

        val fullUrl = "$validated$path"
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(fullUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                useCaches = false
                instanceFollowRedirects = false
                setRequestProperty("Accept", "application/json")
                if (!token.isNullOrBlank()) {
                    setRequestProperty("Authorization", "Bearer $token")
                }
                if (method == "POST") {
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    setRequestProperty(CLIENT_HEADER_NAME, CLIENT_HEADER_VALUE)
                    doOutput = true
                }
            }

            if (method == "POST") {
                val payloadBytes = (body?.toString() ?: "{}").toByteArray(Charsets.UTF_8)
                conn.setFixedLengthStreamingMode(payloadBytes.size)
                conn.outputStream.use { out ->
                    out.write(payloadBytes)
                    out.flush()
                }
            }

            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val responseText = if (stream != null) readBoundedUtf8(stream) else ""

            val headers = buildMap {
                conn.headerFields?.forEach { (k, vals) ->
                    if (k != null && !vals.isNullOrEmpty()) {
                        put(k.lowercase(), vals.first())
                    }
                }
            }

            when (code) {
                in 200..299 -> {
                    val parsed = parser(RawHttpResponse(code, responseText, headers))
                    ApiResult.Success(parsed, statusCode = code)
                }
                HttpURLConnection.HTTP_UNAUTHORIZED -> {
                    val msg = ApiParsers.parseErrorMessage(responseText) ?: "Invalid or missing dashboard token."
                    ApiResult.Unauthorized(msg)
                }
                429 -> {
                    val retrySec = ApiParsers.parseRetryAfterSec(responseText)
                    val msg = ApiParsers.parseErrorMessage(responseText)
                        ?: if (retrySec != null) "Too many failed attempts; retry in ${retrySec}s." else "Rate limited by Master."
                    ApiResult.Unauthorized(msg, retryAfterSec = retrySec)
                }
                HttpURLConnection.HTTP_FORBIDDEN -> {
                    val msg = ApiParsers.parseErrorMessage(responseText)
                        ?: "Action requires dashboard login enabled on Master (pc dashboard-login on)."
                    ApiResult.Forbidden(msg)
                }
                HttpURLConnection.HTTP_NOT_FOUND -> {
                    val msg = ApiParsers.parseErrorMessage(responseText) ?: "Endpoint not available on this Master version."
                    ApiResult.NotFound(msg)
                }
                HttpURLConnection.HTTP_CONFLICT -> {
                    val msg = ApiParsers.parseErrorMessage(responseText) ?: "Operation already in progress or conflicted."
                    ApiResult.Error(msg, statusCode = code)
                }
                HttpURLConnection.HTTP_UNAVAILABLE -> {
                    val msg = ApiParsers.parseErrorMessage(responseText) ?: "Master is still collecting its first health sample."
                    ApiResult.Error(msg, statusCode = code)
                }
                else -> {
                    val msg = ApiParsers.parseErrorMessage(responseText) ?: "Master returned HTTP $code."
                    ApiResult.Error(msg, statusCode = code)
                }
            }
        } catch (_: SocketTimeoutException) {
            ApiResult.Error("Connection timed out reaching Master.")
        } catch (exc: IOException) {
            ApiResult.Error("Could not reach Master: ${exc.message ?: exc.javaClass.simpleName}")
        } catch (exc: Exception) {
            ApiResult.Error("Unexpected error parsing Master response: ${exc.message ?: exc.javaClass.simpleName}")
        } finally {
            conn?.disconnect()
        }
    }

    private fun readBoundedUtf8(stream: java.io.InputStream): String {
        stream.use { input ->
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                total += read
                if (total > MAX_RESPONSE_BYTES) {
                    throw IOException("Master response exceeded ${MAX_RESPONSE_BYTES / (1024 * 1024)} MiB limit")
                }
                out.write(buf, 0, read)
            }
            return out.toString(Charsets.UTF_8.name())
        }
    }
}
