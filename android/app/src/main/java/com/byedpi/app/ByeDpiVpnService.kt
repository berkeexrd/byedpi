package com.byedpi.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.TileService

/**
 * Rootless, system-wide Android VpnService backed by our pure-Rust TUN VPN engine (`byedpi-core`).
 *
 * Routes ALL apps (Discord, Roblox, Chrome, Instagram, games, etc.) through `netstack-smoltcp`:
 * - TCP flows -> SmartAuto RFC-safe TLS/SNI split (zero CSS breakage, zero speed impact)
 * - UDP/53 DNS -> Built-in encrypted DoH (defeats mobile carrier DNS poisoning)
 * - UDP/443 QUIC -> Clean fallback to TCP/TLS when enabled
 * - Other UDP -> Direct NAT relay
 *
 * Excludes this package (`addDisallowedApplication`) so Rust's outbound sockets go straight
 * to Wi-Fi/5G without any routing loop.
 */
class ByeDpiVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.byedpi.app.START"
        const val ACTION_STOP = "com.byedpi.app.STOP"
        const val EXTRA_CONFIG_JSON = "config_json"
        private const val CHANNEL_ID = "byedpi_vpn_channel"
        private const val NOTIF_ID = 1080

        @Volatile
        var startedAtMs: Long = 0L
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                val cfgJson = intent?.getStringExtra(EXTRA_CONFIG_JSON)
                    ?: PrefsStore.load(this).toCoreConfigJson()
                startVpn(cfgJson)
            }
        }
        return START_STICKY
    }

    private fun startVpn(configJson: String) {
        if (ByeDpiNative.isRunning()) {
            ByeDpiNative.stop()
        }

        createNotificationChannel()
        startForeground(NOTIF_ID, buildNotification())

        val builder = Builder()
            .setSession("ByeDPI")
            .addAddress("10.10.0.2", 32)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .setMtu(1500)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Critical: exclude our own package so Rust's outbound TCP/DoH/UDP sockets never loop into VPN
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
        }

        val pfd = builder.establish()
        if (pfd == null) {
            stopSelf()
            return
        }

        // Transfer ownership of the TUN fd directly to Rust `OwnedFd`
        val tunFd = pfd.detachFd()
        val rc = ByeDpiNative.startVpn(tunFd, configJson)
        if (rc < 0) {
            stopVpn()
            stopSelf()
            return
        }

        startedAtMs = System.currentTimeMillis()
        requestTileRefresh()
    }

    private fun stopVpn() {
        ByeDpiNative.stop()
        startedAtMs = 0L
        stopForeground(STOP_FOREGROUND_REMOVE)
        requestTileRefresh()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    private fun requestTileRefresh() {
        try {
            TileService.requestListeningState(
                this,
                ComponentName(this, ByeDpiTileService::class.java)
            )
        } catch (_: Exception) {
        }
    }

    private fun createNotificationChannel() {
        val mgr = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            "ByeDPI Koruma",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            setShowBadge(false)
        }
        mgr.createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ByeDpiVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("ByeDPI Koruma Aktif")
            .setContentText("Akıllı DPI Bypass & Şifreli DoH çalışıyor")
            .setSmallIcon(R.drawable.ic_vpn_tile)
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null, "Durdur", stopIntent).build())
            .setOngoing(true)
            .build()
    }
}
