import Combine
import Foundation
import NetworkExtension

@MainActor
final class VpnManager: ObservableObject {
    @Published var config: AppConfig = ConfigStore.load()
    @Published var status: NEVPNStatus = .disconnected
    @Published var stats: StatsSnapshot = StatsSnapshot()
    @Published var uptimeSeconds: Int = 0
    @Published var errorMessage: String?

    @Published var diagBusy: Bool = false
    @Published var diagReport: DiagnosticReport?

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var pollTimer: Timer?

    var isConnected: Bool {
        status == .connected || status == .connecting || status == .reasserting
    }

    init() {
        loadManager()
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let self = self,
                  let conn = notification.object as? NEVPNConnection
            else { return }
            Task { @MainActor in
                self.status = conn.status
                self.syncTimer()
            }
        }
    }

    deinit {
        if let obs = statusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
        pollTimer?.invalidate()
    }

    private var extensionBundleId: String {
        let base = Bundle.main.bundleIdentifier ?? "com.byedpi.ios"
        return "\(base).PacketTunnel"
    }

    func loadManager() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            Task { @MainActor in
                guard let self = self else { return }
                if let error = error {
                    self.errorMessage = error.localizedDescription
                    return
                }
                if let existing = managers?.first(where: {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                        == self.extensionBundleId
                }) ?? managers?.first {
                    self.manager = existing
                    self.status = existing.connection.status
                    self.syncTimer()
                }
            }
        }
    }

    func updateConfig(_ next: AppConfig, restartIfConnected: Bool = true) {
        config = next
        ConfigStore.save(next)
        if restartIfConnected && status == .connected {
            restartTunnel()
        }
    }

    func toggle() {
        if isConnected {
            stopTunnel()
        } else {
            startTunnel()
        }
    }

    func startTunnel() {
        errorMessage = nil
        let target = manager ?? NETunnelProviderManager()

        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = extensionBundleId
        proto.serverAddress = "ByeDPI"
        proto.providerConfiguration = ["configJson": config.toCoreConfigJson()]

        target.protocolConfiguration = proto
        target.localizedDescription = "ByeDPI"
        target.isEnabled = true

        target.saveToPreferences { [weak self] saveErr in
            Task { @MainActor in
                guard let self = self else { return }
                if let saveErr = saveErr {
                    self.errorMessage = "VPN profili kaydedilemedi: \(saveErr.localizedDescription)"
                    return
                }
                target.loadFromPreferences { loadErr in
                    Task { @MainActor in
                        if let loadErr = loadErr {
                            self.errorMessage = loadErr.localizedDescription
                            return
                        }
                        self.manager = target
                        do {
                            let opts: [String: NSObject] = [
                                "configJson": self.config.toCoreConfigJson() as NSString
                            ]
                            try target.connection.startVPNTunnel(options: opts)
                            self.status = target.connection.status
                            self.syncTimer()
                        } catch {
                            self.errorMessage = "Tünel başlatılamadı: \(error.localizedDescription)"
                        }
                    }
                }
            }
        }
    }

    func stopTunnel() {
        manager?.connection.stopVPNTunnel()
        status = .disconnected
        stats = StatsSnapshot()
        uptimeSeconds = 0
        syncTimer()
    }

    func restartTunnel() {
        stopTunnel()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
            self?.startTunnel()
        }
    }

    func runDiagnostics() {
        guard !diagBusy else { return }
        diagBusy = true
        diagReport = nil
        let cfgJson = config.toCoreConfigJson()

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let jsonStr: String = cfgJson.withCString { cStr in
                guard let ptr = byedpi_diagnostics_json(cStr) else { return "{}" }
                let s = String(cString: ptr)
                byedpi_free_string(ptr)
                return s
            }
            let decoded: DiagnosticReport? = jsonStr.data(using: .utf8)
                .flatMap { try? JSONDecoder().decode(DiagnosticReport.self, from: $0) }
            DispatchQueue.main.async {
                self?.diagReport = decoded
                self?.diagBusy = false
            }
        }
    }

    private func syncTimer() {
        pollTimer?.invalidate()
        pollTimer = nil
        guard status == .connected else {
            uptimeSeconds = 0
            return
        }
        pollTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshLiveTelemetry()
            }
        }
        refreshLiveTelemetry()
    }

    private func refreshLiveTelemetry() {
        guard let mgr = manager, mgr.connection.status == .connected else { return }
        if let connectedDate = mgr.connection.connectedDate {
            uptimeSeconds = max(0, Int(Date().timeIntervalSince(connectedDate)))
        }
        guard let session = mgr.connection as? NETunnelProviderSession,
              let msg = "stats".data(using: .utf8)
        else { return }

        try? session.sendProviderMessage(msg) { [weak self] responseData in
            guard let data = responseData,
                  let decoded = try? JSONDecoder().decode(StatsSnapshot.self, from: data)
            else { return }
            Task { @MainActor in
                self?.stats = decoded
            }
        }
    }
}
