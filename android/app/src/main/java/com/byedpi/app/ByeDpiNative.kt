package com.byedpi.app

/**
 * JNI bridge into pure-Rust `byedpi-ffi` (`libbyedpi_ffi.so`).
 */
object ByeDpiNative {
    init {
        System.loadLibrary("byedpi_ffi")
    }

    /** Starts full system-wide TUN VPN engine taking ownership of `tunFd` (from `detachFd()`). */
    external fun startVpn(tunFd: Int, configJson: String?): Int

    /** Starts local SOCKS5/HTTP proxy mode only. */
    external fun start(configJson: String?): Int

    /** Stops the running Rust engine cleanly and closes the TUN descriptor. */
    external fun stop(): Int

    /** Returns true if the Rust engine is currently running. */
    external fun isRunning(): Boolean

    /** Returns live atomic metrics JSON snapshot (zero disk logs). */
    external fun getStatsJson(): String

    /** Runs live DoH + DPI diagnostic probes and returns JSON report. */
    external fun runDiagnosticsJson(configJson: String?): String
}
