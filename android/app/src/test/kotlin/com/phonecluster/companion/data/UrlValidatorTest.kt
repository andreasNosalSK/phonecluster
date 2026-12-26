package com.phonecluster.companion.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlValidatorTest {

    @Test
    fun acceptsValidHttpAndHttpsUrlsAndStripsTrailingSlashes() {
        assertEquals(
            UrlValidationResult.Valid("http://10.0.2.2:8080"),
            UrlValidator.validate("http://10.0.2.2:8080/"),
        )
        assertEquals(
            UrlValidationResult.Valid("http://10.0.2.2:8080"),
            UrlValidator.validate("HTTP://10.0.2.2:8080///"),
        )
        assertEquals(
            UrlValidationResult.Valid("https://master.tail1234.ts.net"),
            UrlValidator.validate("https://Master.Tail1234.ts.net/"),
        )
        assertEquals(
            UrlValidationResult.Valid("http://192.168.1.42:8080"),
            UrlValidator.validate("http://192.168.1.42:8080"),
        )
        assertEquals(
            UrlValidationResult.Valid("http://[::1]:8080"),
            UrlValidator.validate("http://[::1]:8080/"),
        )
        assertEquals(
            UrlValidationResult.Valid("https://homelab.example.com/phonecluster"),
            UrlValidator.validate("https://homelab.example.com/phonecluster/"),
        )
    }

    @Test
    fun rejectsNonHttpSchemesAndMissingScheme() {
        val cases = listOf(
            "",
            "10.0.2.2:8080",
            "ftp://10.0.2.2:8080",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ws://10.0.2.2:8080",
        )
        for (raw in cases) {
            val res = UrlValidator.validate(raw)
            assertTrue("Expected Invalid for '$raw', got $res", res is UrlValidationResult.Invalid)
        }
    }

    @Test
    fun rejectsEmbeddedUserInfo() {
        val cases = listOf(
            "http://admin:secret@10.0.2.2:8080",
            "https://user@master.tail.ts.net",
            "http://:@10.0.2.2:8080",
        )
        for (raw in cases) {
            val res = UrlValidator.validate(raw)
            assertTrue("Expected Invalid for userinfo '$raw', got $res", res is UrlValidationResult.Invalid)
        }
    }

    @Test
    fun rejectsWhitespaceAndControlChars() {
        val cases = listOf(
            " http://10.0.2.2:8080",
            "http://10.0.2.2:8080 ",
            "http://10.0.2.2:8080/bad path",
            "http://10.0.2.2:8080\r\nX-Injected: 1",
            "http://10.0.2.2:8080\t",
            "http://10.0.2.2:8080\u0000",
        )
        for (raw in cases) {
            val res = UrlValidator.validate(raw)
            assertTrue("Expected Invalid for whitespace/ctrl '$raw', got $res", res is UrlValidationResult.Invalid)
        }
    }

    @Test
    fun rejectsQueryFragmentInvalidPortsAndTraversal() {
        val cases = listOf(
            "http://10.0.2.2:8080?token=abc",
            "http://10.0.2.2:8080#section",
            "http://:8080",
            "http://10.0.2.2:",
            "http://10.0.2.2:0",
            "http://10.0.2.2:70000",
            "http://10.0.2.2:8080/../admin",
        )
        for (raw in cases) {
            val res = UrlValidator.validate(raw)
            assertTrue("Expected Invalid for '$raw', got $res", res is UrlValidationResult.Invalid)
        }
    }
}
