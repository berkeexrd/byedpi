package com.byedpi.app

import android.content.Intent
import android.net.VpnService
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * Android Quick Settings Tile — lets the user toggle ByeDPI directly from the top shade.
 */
class ByeDpiTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        syncTileState()
    }

    override fun onClick() {
        super.onClick()
        if (ByeDpiNative.isRunning()) {
            val stopIntent = Intent(this, ByeDpiVpnService::class.java).apply {
                action = ByeDpiVpnService.ACTION_STOP
            }
            startService(stopIntent)
        } else {
            val prep = VpnService.prepare(this)
            if (prep != null) {
                // VPN permission not yet granted -> open app to prompt user once
                val open = Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                startActivityAndCollapse(open)
            } else {
                val cfg = PrefsStore.load(this).toCoreConfigJson()
                val startIntent = Intent(this, ByeDpiVpnService::class.java).apply {
                    action = ByeDpiVpnService.ACTION_START
                    putExtra(ByeDpiVpnService.EXTRA_CONFIG_JSON, cfg)
                }
                startForegroundService(startIntent)
            }
        }
        syncTileState()
    }

    private fun syncTileState() {
        val tile = qsTile ?: return
        val active = runCatching { ByeDpiNative.isRunning() }.getOrDefault(false)
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "ByeDPI"
        tile.subtitle = if (active) "Aktif" else "Kapalı"
        tile.updateTile()
    }
}
