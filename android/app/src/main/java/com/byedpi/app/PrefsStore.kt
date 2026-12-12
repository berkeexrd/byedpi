package com.byedpi.app

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class AppPrefs(
    val profile: String = "auto",
    val mode: String = "smart-auto",
    val doh: String = "cloudflare",
    val blockQuic: Boolean = true,
    val forceDomains: List<String> = DEFAULT_FORCE_DOMAINS,
    val exemptDomains: List<String> = DEFAULT_EXEMPT_DOMAINS
) {
    fun toCoreConfigJson(): String {
        val obj = JSONObject().apply {
            put("listen_addr", "127.0.0.1:1080")
            put("profile", profile)
            put("mode", mode)
            put("doh_provider", doh)
            put("block_quic", blockQuic)
            put("probe_timeout_ms", 1800)
            put("connect_timeout_ms", 5000)
            put("force_bypass_domains", JSONArray(forceDomains))
            put("exempt_domains", JSONArray(exemptDomains))
        }
        return obj.toString()
    }

    companion object {
        val DEFAULT_FORCE_DOMAINS = listOf(
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "discord.media",
            "roblox.com",
            "rbxcdn.com",
            "wattpad.com",
            "pastebin.com",
            "imgur.com"
        )
        val DEFAULT_EXEMPT_DOMAINS = listOf(
            "localhost",
            "local",
            "lan",
            "turkiye.gov.tr",
            "edevlet.gov.tr",
            "gov.tr"
        )
    }
}

object PrefsStore {
    private const val PREFS_NAME = "byedpi_prefs"

    fun load(context: Context): AppPrefs {
        val sp = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val forceCsv = sp.getString("force_domains", null)
        val exemptCsv = sp.getString("exempt_domains", null)
        return AppPrefs(
            profile = sp.getString("profile", "auto") ?: "auto",
            mode = sp.getString("mode", "smart-auto") ?: "smart-auto",
            doh = sp.getString("doh", "cloudflare") ?: "cloudflare",
            blockQuic = sp.getBoolean("block_quic", true),
            forceDomains = forceCsv?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }
                ?: AppPrefs.DEFAULT_FORCE_DOMAINS,
            exemptDomains = exemptCsv?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }
                ?: AppPrefs.DEFAULT_EXEMPT_DOMAINS
        )
    }

    fun save(context: Context, prefs: AppPrefs) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putString("profile", prefs.profile)
            .putString("mode", prefs.mode)
            .putString("doh", prefs.doh)
            .putBoolean("block_quic", prefs.blockQuic)
            .putString("force_domains", prefs.forceDomains.joinToString(","))
            .putString("exempt_domains", prefs.exemptDomains.joinToString(","))
            .apply()
    }
}
