package com.phonecluster.companion.data

import java.net.URI
import java.net.URISyntaxException

sealed class UrlValidationResult {
    data class Valid(val normalizedUrl: String) : UrlValidationResult()
    data class Invalid(val reason: String) : UrlValidationResult()
}

/**
 * Strictly validates PhoneCluster Master base URLs:
 * - Only http:// or https:// schemes are permitted
 * - Rejects whitespace, control characters, embedded userinfo (user:pass@), query strings, and fragments
 * - Requires a valid host and (if specified) port in 1..65535
 * - Normalizes scheme/host casing and strips trailing slashes
 */
object UrlValidator {
    private const val MAX_URL_LENGTH = 512

    fun validate(raw: String): UrlValidationResult {
        if (raw.isEmpty()) {
            return UrlValidationResult.Invalid("Master URL is required.")
        }
        if (raw.length > MAX_URL_LENGTH) {
            return UrlValidationResult.Invalid("Master URL is too long.")
        }
        for (ch in raw) {
            if (ch.code <= 0x1F || ch.code == 0x7F || ch.isWhitespace()) {
                return UrlValidationResult.Invalid("Master URL must not contain spaces or control characters.")
            }
        }

        val lower = raw.lowercase()
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            return UrlValidationResult.Invalid("Master URL must start with http:// or https://.")
        }

        if (raw.contains('?') || raw.contains('#')) {
            return UrlValidationResult.Invalid("Master URL must not include a query string or fragment.")
        }

        val uri = try {
            URI(raw)
        } catch (_: URISyntaxException) {
            return UrlValidationResult.Invalid("Master URL is malformed.")
        }

        val scheme = uri.scheme?.lowercase()
        if (scheme != "http" && scheme != "https") {
            return UrlValidationResult.Invalid("Only http:// and https:// URLs are supported.")
        }

        val rawAuthority = uri.rawAuthority
        if (rawAuthority.isNullOrBlank()) {
            return UrlValidationResult.Invalid("Master URL must include a hostname or IP address.")
        }
        if (uri.rawUserInfo != null || rawAuthority.contains('@')) {
            return UrlValidationResult.Invalid("Embedded credentials (user:pass@) are not allowed in Master URL.")
        }

        val host = uri.host
        if (host.isNullOrBlank()) {
            return UrlValidationResult.Invalid("Master URL must include a valid host.")
        }
        if (host.any { it == '\\' || it == '/' || it == '@' }) {
            return UrlValidationResult.Invalid("Master URL host contains invalid characters.")
        }

        val port = uri.port
        if (port != -1 && (port < 1 || port > 65535)) {
            return UrlValidationResult.Invalid("Port must be between 1 and 65535.")
        }
        // Reject explicit empty port like "http://10.0.2.2:" or non-numeric port
        val authorityHostPort = if (rawAuthority.startsWith("[")) {
            val closeIdx = rawAuthority.indexOf(']')
            if (closeIdx < 0) return UrlValidationResult.Invalid("Invalid IPv6 host syntax.")
            rawAuthority.substring(closeIdx + 1)
        } else {
            val colonIdx = rawAuthority.indexOf(':')
            if (colonIdx >= 0) rawAuthority.substring(colonIdx) else ""
        }
        if (authorityHostPort.isNotEmpty()) {
            if (!authorityHostPort.startsWith(":")) {
                return UrlValidationResult.Invalid("Invalid host/port syntax.")
            }
            val portStr = authorityHostPort.substring(1)
            val parsedPort = portStr.toIntOrNull()
            if (parsedPort == null || parsedPort !in 1..65535) {
                return UrlValidationResult.Invalid("Port must be a number between 1 and 65535.")
            }
        }

        val rawPath = uri.rawPath ?: ""
        val segments = rawPath.split('/').filter { it.isNotEmpty() }
        if (segments.any { it == ".." || it == "." }) {
            return UrlValidationResult.Invalid("Master URL path must not contain relative segments.")
        }
        val normalizedPath = rawPath.trimEnd('/')

        val normalizedHost = host.lowercase()
        val hostPart = if (normalizedHost.contains(':') && !normalizedHost.startsWith("[")) {
            "[$normalizedHost]"
        } else {
            normalizedHost
        }
        val portSuffix = if (port != -1) ":$port" else ""
        return UrlValidationResult.Valid("$scheme://$hostPart$portSuffix$normalizedPath")
    }
}
