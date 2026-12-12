package com.byedpi.app

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

// Pure Zinc-950 shadcn/Linear palette matching desktop GUI
private val BgCanvas = Color(0xFF09090B)
private val BgCard = Color(0xFF111114)
private val BgTrack = Color(0xFF0C0C0F)
private val BgElevated = Color(0xFF1C1C22)
private val BorderCard = Color(0xFF222228)
private val BorderStrong = Color(0xFF34343E)
private val TextPrimary = Color(0xFFFAFAFA)
private val TextSecondary = Color(0xFFA1A1AA)
private val TextMuted = Color(0xFF71717A)
private val Emerald = Color(0xFF22C55E)
private val EmeraldText = Color(0xFF4ADE80)
private val EmeraldSoft = Color(0xFF0C2416)
private val DangerText = Color(0xFFF87171)
private val DangerSoft = Color(0xFF2A1216)

class MainActivity : ComponentActivity() {

    private var pendingConfigJson: String? = null

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) {
                launchVpnService(pendingConfigJson)
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            ByeDpiAndroidApp(
                onStart = { cfg -> requestAndStartVpn(cfg) },
                onStop = { stopVpnService() }
            )
        }
    }

    private fun requestAndStartVpn(configJson: String) {
        pendingConfigJson = configJson
        val prep = VpnService.prepare(this)
        if (prep != null) {
            vpnPermissionLauncher.launch(prep)
        } else {
            launchVpnService(configJson)
        }
    }

    private fun launchVpnService(configJson: String?) {
        val intent = Intent(this, ByeDpiVpnService::class.java).apply {
            action = ByeDpiVpnService.ACTION_START
            putExtra(ByeDpiVpnService.EXTRA_CONFIG_JSON, configJson)
        }
        startForegroundService(intent)
    }

    private fun stopVpnService() {
        val intent = Intent(this, ByeDpiVpnService::class.java).apply {
            action = ByeDpiVpnService.ACTION_STOP
        }
        startService(intent)
    }
}

private enum class MobileTab { OVERVIEW, SITES, SETTINGS }

@Composable
private fun ByeDpiAndroidApp(
    onStart: (String) -> Unit,
    onStop: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var prefs by remember { mutableStateOf(PrefsStore.load(context)) }
    var tab by remember { mutableStateOf(MobileTab.OVERVIEW) }
    var running by remember { mutableStateOf(false) }
    var uptimeSec by remember { mutableLongStateOf(0L) }
    var bypassed by remember { mutableLongStateOf(0L) }
    var direct by remember { mutableLongStateOf(0L) }
    var totalBytes by remember { mutableLongStateOf(0L) }

    var showDiag by remember { mutableStateOf(false) }
    var diagBusy by remember { mutableStateOf(false) }
    var diagJson by remember { mutableStateOf<JSONObject?>(null) }

    LaunchedEffect(Unit) {
        while (true) {
            running = runCatching { ByeDpiNative.isRunning() }.getOrDefault(false)
            if (running) {
                val started = ByeDpiVpnService.startedAtMs
                uptimeSec = if (started > 0) (System.currentTimeMillis() - started) / 1000L else 0L
                runCatching {
                    val obj = JSONObject(ByeDpiNative.getStatsJson())
                    bypassed = obj.optLong("bypassed_connections", 0L)
                    direct = obj.optLong("direct_connections", 0L)
                    totalBytes = obj.optLong("bytes_tx", 0L) + obj.optLong("bytes_rx", 0L)
                }
            } else {
                uptimeSec = 0L
            }
            delay(600)
        }
    }

    fun updatePrefs(next: AppPrefs, restartIfRunning: Boolean = true) {
        prefs = next
        PrefsStore.save(context, next)
        if (restartIfRunning && running) {
            onStart(next.toCoreConfigJson())
        }
    }

    Surface(modifier = Modifier.fillMaxSize(), color = BgCanvas) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
        ) {
            // Minimal Header Bar (zero cluttered pills)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 14.dp)
            ) {
                Text(
                    "ByeDPI",
                    color = TextPrimary,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.SemiBold
                )
                if (running) {
                    Spacer(Modifier.width(8.dp))
                    Box(modifier = Modifier.size(7.dp).background(Emerald, CircleShape))
                }
            }
            HorizontalDivider(color = BorderCard, thickness = 1.dp)

            // Clean Underline Tabs
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp)
            ) {
                listOf(
                    MobileTab.OVERVIEW to "Genel",
                    MobileTab.SITES to "Siteler",
                    MobileTab.SETTINGS to "Ayarlar"
                ).forEach { (item, label) ->
                    val sel = tab == item
                    Column(
                        modifier = Modifier
                            .clickable {
                                showDiag = false
                                tab = item
                            }
                            .padding(horizontal = 12.dp, vertical = 12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Text(
                            label,
                            color = if (sel) TextPrimary else TextMuted,
                            fontSize = 14.sp,
                            fontWeight = if (sel) FontWeight.Medium else FontWeight.Normal
                        )
                        Spacer(Modifier.height(6.dp))
                        Box(
                            modifier = Modifier
                                .width(28.dp)
                                .height(2.dp)
                                .background(if (sel) TextPrimary else Color.Transparent)
                        )
                    }
                }
            }
            HorizontalDivider(color = BorderCard, thickness = 1.dp)

            // Content
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 20.dp, vertical = 16.dp)
            ) {
                if (showDiag) {
                    DiagnosticsSheet(
                        busy = diagBusy,
                        report = diagJson,
                        onClose = { showDiag = false },
                        onApplyProfile = { rec ->
                            updatePrefs(prefs.copy(profile = rec))
                            showDiag = false
                        }
                    )
                } else {
                    when (tab) {
                        MobileTab.OVERVIEW -> OverviewTab(
                            running = running,
                            uptimeSec = uptimeSec,
                            prefs = prefs,
                            bypassed = bypassed,
                            direct = direct,
                            totalBytes = totalBytes,
                            onToggle = {
                                if (running) onStop() else onStart(prefs.toCoreConfigJson())
                            },
                            onSelectProfile = { p -> updatePrefs(prefs.copy(profile = p)) },
                            onRunDiagnostics = {
                                showDiag = true
                                diagBusy = true
                                diagJson = null
                                scope.launch {
                                    val raw = withContext(Dispatchers.IO) {
                                        runCatching {
                                            ByeDpiNative.runDiagnosticsJson(prefs.toCoreConfigJson())
                                        }.getOrDefault("{}")
                                    }
                                    diagJson = runCatching { JSONObject(raw) }.getOrNull()
                                    diagBusy = false
                                }
                            }
                        )

                        MobileTab.SITES -> SitesTab(
                            prefs = prefs,
                            onUpdate = { updatePrefs(it) }
                        )

                        MobileTab.SETTINGS -> SettingsTab(
                            prefs = prefs,
                            onUpdate = { updatePrefs(it) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun OverviewTab(
    running: Boolean,
    uptimeSec: Long,
    prefs: AppPrefs,
    bypassed: Long,
    direct: Long,
    totalBytes: Long,
    onToggle: () -> Unit,
    onSelectProfile: (String) -> Unit,
    onRunDiagnostics: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Hero Status & Monochrome CTA Card (zero cheesy orb)
        DarkCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(9.dp)
                            .background(if (running) Emerald else Color(0xFF52525B), CircleShape)
                    )
                    Spacer(Modifier.width(9.dp))
                    Text(
                        if (running) "Koruma Aktif" else "Koruma Kapalı",
                        color = TextPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                Text(
                    if (running) formatUptime(uptimeSec) else "TUN VPN",
                    color = TextMuted,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(
                if (running) "${dohLabel(prefs.doh)}  •  RFC-uyumlu TLS bölme aktif"
                else "${dohLabel(prefs.doh)} ve akıllı DPI bypass başlatılmaya hazır.",
                color = TextSecondary,
                fontSize = 13.sp
            )
            Spacer(Modifier.height(16.dp))
            Button(
                onClick = onToggle,
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (running) BgElevated else TextPrimary,
                    contentColor = if (running) TextPrimary else BgCanvas
                ),
                border = if (running) BorderStroke(1.dp, BorderStrong) else null,
                shape = RoundedCornerShape(8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(44.dp)
            ) {
                Text(
                    if (running) "Korumayı Durdur" else "Korumayı Başlat",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }

        // 3-Card Minimal KPI Grid
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            KpiCard("Bypass", bypassed.toString(), Modifier.weight(1f))
            KpiCard("Direkt", direct.toString(), Modifier.weight(1f))
            KpiCard("Trafik", formatBytes(totalBytes), Modifier.weight(1f))
        }

        // Quick ISP Profile Selector
        DarkCard {
            Text("ISS Profili", color = TextSecondary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
            Spacer(Modifier.height(8.dp))
            SegmentedBar(
                items = listOf(
                    "auto" to "Oto",
                    "turk-telekom" to "TTNet",
                    "superonline" to "Superonline",
                    "turknet" to "TurkNet"
                ),
                selected = prefs.profile,
                onSelect = onSelectProfile
            )
        }

        // Diagnostics Action Card
        DarkCard(onClick = onRunDiagnostics) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Bağlantı ve DPI Testi", color = TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                    Text("ISS engelini ve DoH durumunu test et", color = TextMuted, fontSize = 12.sp)
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .background(BgElevated)
                        .border(1.dp, BorderStrong, RoundedCornerShape(6.dp))
                        .padding(horizontal = 10.dp, vertical = 6.dp)
                ) {
                    Text("Test Et", color = TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                }
            }
        }
    }
}

@Composable
private fun SitesTab(prefs: AppPrefs, onUpdate: (AppPrefs) -> Unit) {
    var forceTab by remember { mutableStateOf(true) }
    var input by remember { mutableStateOf("") }

    Column(modifier = Modifier.fillMaxSize()) {
        SegmentedBar(
            items = listOf(true to "Hızlı Bypass", false to "Muaf (Direkt)"),
            selected = forceTab,
            onSelect = { forceTab = it }
        )
        Spacer(Modifier.height(12.dp))

        DarkCard {
            Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = input,
                    onValueChange = { input = it },
                    placeholder = { Text("domain.com ekle...", color = TextMuted, fontSize = 13.sp) },
                    singleLine = true,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = TextPrimary,
                        unfocusedBorderColor = BorderCard,
                        focusedTextColor = TextPrimary,
                        unfocusedTextColor = TextPrimary
                    ),
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                Button(
                    onClick = {
                        val clean = input.trim().lowercase()
                        if (clean.isNotEmpty()) {
                            val next = if (forceTab) {
                                if (clean in prefs.forceDomains) prefs
                                else prefs.copy(forceDomains = prefs.forceDomains + clean)
                            } else {
                                if (clean in prefs.exemptDomains) prefs
                                else prefs.copy(exemptDomains = prefs.exemptDomains + clean)
                            }
                            onUpdate(next)
                            input = ""
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = TextPrimary,
                        contentColor = BgCanvas
                    ),
                    shape = RoundedCornerShape(8.dp),
                    modifier = Modifier.height(52.dp)
                ) {
                    Text("Ekle", fontWeight = FontWeight.SemiBold)
                }
            }

            Spacer(Modifier.height(12.dp))
            HorizontalDivider(color = BorderCard)
            Spacer(Modifier.height(10.dp))

            val list = if (forceTab) prefs.forceDomains else prefs.exemptDomains
            Column(
                modifier = Modifier
                    .weight(1f, fill = false)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                list.forEach { domain ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(BgElevated)
                            .border(1.dp, BorderCard, RoundedCornerShape(8.dp))
                            .padding(horizontal = 12.dp, vertical = 9.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(domain, color = TextPrimary, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
                        Text(
                            "×",
                            color = DangerText,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.clickable {
                                val next = if (forceTab) {
                                    prefs.copy(forceDomains = prefs.forceDomains - domain)
                                } else {
                                    prefs.copy(exemptDomains = prefs.exemptDomains - domain)
                                }
                                onUpdate(next)
                            }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsTab(prefs: AppPrefs, onUpdate: (AppPrefs) -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("MOTOR & DNS", color = TextMuted, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
        DarkCard {
            Text("Çalışma Modu", color = TextSecondary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
            Spacer(Modifier.height(8.dp))
            SegmentedBar(
                items = listOf(
                    "smart-auto" to "Akıllı Oto",
                    "always-desync" to "Her Zaman",
                    "list-only" to "Liste"
                ),
                selected = prefs.mode,
                onSelect = { onUpdate(prefs.copy(mode = it)) }
            )

            Spacer(Modifier.height(14.dp))
            HorizontalDivider(color = BorderCard)
            Spacer(Modifier.height(14.dp))

            Text("Şifreli DNS (DoH)", color = TextSecondary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
            Spacer(Modifier.height(8.dp))
            SegmentedBar(
                items = listOf(
                    "cloudflare" to "Cloudflare",
                    "quad9" to "Quad9",
                    "google" to "Google",
                    "ad-guard" to "AdGuard"
                ),
                selected = prefs.doh,
                onSelect = { onUpdate(prefs.copy(doh = it)) }
            )
        }

        Text("AĞ", color = TextMuted, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
        DarkCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("QUIC → TCP Koruması", color = TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                    Text("HTTP/3 takılmalarını önler", color = TextMuted, fontSize = 12.sp)
                }
                Switch(
                    checked = prefs.blockQuic,
                    onCheckedChange = { onUpdate(prefs.copy(blockQuic = it)) },
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = Color.White,
                        checkedTrackColor = Emerald
                    )
                )
            }
        }
    }
}

@Composable
private fun DiagnosticsSheet(
    busy: Boolean,
    report: JSONObject?,
    onClose: () -> Unit,
    onApplyProfile: (String) -> Unit
) {
    DarkCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("ISS & DPI Tanı Testi", color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            TextButton(onClick = onClose) { Text("Kapat", color = TextSecondary) }
        }
        HorizontalDivider(color = BorderCard)
        Spacer(Modifier.height(12.dp))

        if (busy) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 32.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                CircularProgressIndicator(color = TextPrimary)
                Spacer(Modifier.height(12.dp))
                Text("DoH ve DPI engelleri canlı test ediliyor...", color = TextSecondary, fontSize = 13.sp)
            }
        } else if (report != null) {
            val dohOk = report.optBoolean("doh_working", false)
            val rec = report.optString("recommended_profile", "auto")
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatusTag(
                    if (dohOk) "DoH ÇALIŞIYOR" else "DoH HATA",
                    if (dohOk) EmeraldText else DangerText,
                    if (dohOk) EmeraldSoft else DangerSoft
                )
                StatusTag("Önerilen: $rec", TextPrimary, BgElevated)
            }
            Spacer(Modifier.height(12.dp))
            val results = report.optJSONArray("results")
            Column(
                modifier = Modifier
                    .heightIn(max = 300.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (results != null) {
                    for (i in 0 until results.length()) {
                        val item = results.getJSONObject(i)
                        Text(item.optString("domain"), color = TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        val probes = item.optJSONArray("probes") ?: continue
                        for (j in 0 until probes.length()) {
                            val p = probes.getJSONObject(j)
                            val ok = p.optBoolean("success", false)
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    StatusTag(
                                        if (ok) "OK" else "ENGEL",
                                        if (ok) EmeraldText else DangerText,
                                        if (ok) EmeraldSoft else DangerSoft
                                    )
                                    Text(p.optString("strategy"), color = TextSecondary, fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                                }
                                Text("${p.optLong("latency_ms")} ms", color = TextMuted, fontSize = 11.sp)
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.height(14.dp))
            Button(
                onClick = { onApplyProfile(rec) },
                colors = ButtonDefaults.buttonColors(containerColor = TextPrimary, contentColor = BgCanvas),
                shape = RoundedCornerShape(8.dp),
                modifier = Modifier.fillMaxWidth().height(44.dp)
            ) {
                Text("Önerilen Profili Uygula ($rec)", fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun DarkCard(onClick: (() -> Unit)? = null, content: @Composable ColumnScope.() -> Unit) {
    val mod = Modifier
        .fillMaxWidth()
        .clip(RoundedCornerShape(12.dp))
        .background(BgCard)
        .border(1.dp, BorderCard, RoundedCornerShape(12.dp))
        .let { if (onClick != null) it.clickable { onClick() } else it }
        .padding(16.dp)
    Column(modifier = mod, content = content)
}

@Composable
private fun KpiCard(label: String, value: String, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(BgCard)
            .border(1.dp, BorderCard, RoundedCornerShape(10.dp))
            .padding(horizontal = 13.dp, vertical = 12.dp)
    ) {
        Text(label, color = TextMuted, fontSize = 11.sp)
        Spacer(Modifier.height(4.dp))
        Text(value, color = TextPrimary, fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun <T> SegmentedBar(
    items: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(BgTrack)
            .border(1.dp, BorderCard, RoundedCornerShape(8.dp))
            .padding(3.dp)
    ) {
        items.forEach { (value, label) ->
            val isSel = value == selected
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(6.dp))
                    .background(if (isSel) BgElevated else Color.Transparent)
                    .clickable { onSelect(value) }
                    .padding(vertical = 8.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = label,
                    color = if (isSel) TextPrimary else TextMuted,
                    fontSize = 12.sp,
                    fontWeight = if (isSel) FontWeight.Medium else FontWeight.Normal,
                    maxLines = 1
                )
            }
        }
    }
}

@Composable
private fun StatusTag(text: String, fg: Color, bg: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(5.dp))
            .background(bg)
            .padding(horizontal = 7.dp, vertical = 3.dp)
    ) {
        Text(text, color = fg, fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
    }
}

private fun dohLabel(id: String): String = when (id) {
    "cloudflare" -> "Cloudflare DoH"
    "quad9" -> "Quad9 DoH"
    "google" -> "Google DoH"
    "ad-guard" -> "AdGuard DoH"
    else -> "Sistem DNS"
}

private fun formatUptime(secs: Long): String {
    val h = secs / 3600
    val m = (secs % 3600) / 60
    val s = secs % 60
    return "%02d:%02d:%02d".format(h, m, s)
}

private fun formatBytes(bytes: Long): String = when {
    bytes >= 1_073_741_824 -> "%.2f GB".format(bytes / 1_073_741_824.0)
    bytes >= 1_048_576 -> "%.1f MB".format(bytes / 1_048_576.0)
    bytes >= 1024 -> "%.0f KB".format(bytes / 1024.0)
    else -> "$bytes B"
}
