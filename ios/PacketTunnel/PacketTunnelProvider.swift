import Foundation
import NetworkExtension

/// Top-level C callback invoked by Rust `byedpi-ffi` whenever `smoltcp` produces an outgoing IP packet.
private func byedpiWriteCallback(
    ctx: UnsafeMutableRawPointer?,
    data: UnsafePointer<UInt8>?,
    len: Int,
    proto: Int32
) {
    guard let ctx = ctx, let data = data, len > 0 else { return }
    let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
    let packet = Data(bytes: data, count: len)
    provider.writeOutgoingPacket(packet, proto: proto)
}

@objc(PacketTunnelProvider)
final class PacketTunnelProvider: NEPacketTunnelProvider {

    private var isStopping = false
    private let writeQueue = DispatchQueue(label: "com.byedpi.ios.packet-write", qos: .userInteractive)

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        isStopping = false

        let configJson: String =
            (options?["configJson"] as? String)
            ?? ((protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["configJson"] as? String)
            ?? ""

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.10.0.1")
        settings.mtu = 1500

        let ipv4 = NEIPv4Settings(addresses: ["10.10.0.2"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        // Exclude local/private networks so Wi-Fi LAN, AirPlay, and routers stay untouched
        ipv4.excludedRoutes = [
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
        ]
        settings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: ["1.1.1.1"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                completionHandler(error)
                return
            }
            guard let self = self else {
                completionHandler(nil)
                return
            }

            let ctxPtr = Unmanaged.passUnretained(self).toOpaque()
            let rc: Int32 = configJson.withCString { cStr in
                byedpi_ios_start(cStr, byedpiWriteCallback, ctxPtr)
            }

            if rc < 0 {
                let err = NSError(
                    domain: "com.byedpi.ios",
                    code: Int(rc),
                    userInfo: [NSLocalizedDescriptionKey: "ByeDPI Rust engine failed to start (\(rc))"]
                )
                completionHandler(err)
                return
            }

            self.readPacketsLoop()
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        isStopping = true
        _ = byedpi_stop()
        completionHandler()
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let handler = completionHandler else { return }
        let cmd = String(data: messageData, encoding: .utf8) ?? ""
        if cmd == "stats" {
            if let ptr = byedpi_stats_json() {
                let json = String(cString: ptr)
                byedpi_free_string(ptr)
                handler(json.data(using: .utf8))
            } else {
                handler("{}".data(using: .utf8))
            }
        } else {
            handler(nil)
        }
    }

    fileprivate func writeOutgoingPacket(_ packet: Data, proto: Int32) {
        guard !isStopping else { return }
        writeQueue.async { [weak self] in
            guard let self = self, !self.isStopping else { return }
            self.packetFlow.writePackets([packet], withProtocols: [NSNumber(value: proto)])
        }
    }

    private func readPacketsLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self = self, !self.isStopping else { return }
            for packet in packets where !packet.isEmpty {
                packet.withUnsafeBytes { rawBuf in
                    if let base = rawBuf.bindMemory(to: UInt8.self).baseAddress {
                        _ = byedpi_ios_push_packet(base, packet.count)
                    }
                }
            }
            self.readPacketsLoop()
        }
    }
}
