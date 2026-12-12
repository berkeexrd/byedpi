import NetworkExtension
import SwiftUI

private enum AppTab: Hashable {
    case overview
    case sites
    case settings
}

struct ContentView: View {
    @StateObject private var vpn = VpnManager()
    @State private var tab: AppTab = .overview
    @State private var showDiagnostics = false

    // Sites tab state
    @State private var siteModeForce = true
    @State private var newDomain = ""

    var body: some View {
        ZStack {
            Palette.canvas.ignoresSafeArea()

            VStack(spacing: 0) {
                headerBar
                underlineTabBar

                if showDiagnostics {
                    ScrollView(showsIndicators: false) {
                        diagnosticsView
                            .padding(.horizontal, 20)
                            .padding(.vertical, 16)
                    }
                } else {
                    ScrollView(showsIndicators: false) {
                        Group {
                            switch tab {
                            case .overview:
                                overviewTab
                            case .sites:
                                sitesTab
                            case .settings:
                                settingsTab
                            }
                        }
                        .padding(.horizontal, 20)
                        .padding(.vertical, 16)
                    }
                }
            }
        }
        .preferredColorScheme(.dark)
    }

    // MARK: - Minimal Header (Vercel/Linear style — zero ugly badges)

    private var headerBar: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                // Minimal 2-slash geometric mark
                HStack(spacing: 3) {
                    RoundedRectangle(cornerRadius: 1)
                        .fill(Palette.textPrimary)
                        .frame(width: 2.2, height: 12)
                        .rotationEffect(.degrees(18))
                    RoundedRectangle(cornerRadius: 1)
                        .fill(vpn.isConnected ? Palette.emerald : Palette.textMuted)
                        .frame(width: 2.2, height: 12)
                        .rotationEffect(.degrees(18))
                }

                Text("ByeDPI")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(Palette.textPrimary)

                if vpn.status == .connected {
                    Circle()
                        .fill(Palette.emerald)
                        .frame(width: 7, height: 7)
                }

                Spacer()
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 14)

            Rectangle().fill(Palette.hairline).frame(height: 1)
        }
    }

    // MARK: - Clean Underline Tabs

    private var underlineTabBar: some View {
        VStack(spacing: 0) {
            HStack(spacing: 22) {
                tabButton(.overview, "Genel")
                tabButton(.sites, "Siteler")
                tabButton(.settings, "Ayarlar")
                Spacer()
            }
            .padding(.horizontal, 20)

            Rectangle().fill(Palette.hairline).frame(height: 1)
        }
    }

    private func tabButton(_ target: AppTab, _ title: String) -> some View {
        let selected = tab == target && !showDiagnostics
        return Button {
            showDiagnostics = false
            tab = target
        } label: {
            VStack(spacing: 9) {
                Text(title)
                    .font(.system(size: 13.5, weight: selected ? .medium : .regular))
                    .foregroundColor(selected ? Palette.textPrimary : Palette.textMuted)
                    .padding(.top, 11)
                Rectangle()
                    .fill(selected ? Palette.textPrimary : Color.clear)
                    .frame(height: 2)
            }
            .fixedSize(horizontal: true, vertical: false)
        }
        .buttonStyle(.plain)
    }

    // MARK: - Tab 1: Overview

    private var overviewTab: some View {
        VStack(spacing: 12) {
            // Hero Status & Monochrome CTA Card
            ShadcnCard {
                HStack {
                    HStack(spacing: 8) {
                        Circle()
                            .fill(statusDotColor)
                            .frame(width: 8.5, height: 8.5)
                        Text(statusHeadline)
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundColor(Palette.textPrimary)
                    }
                    Spacer()
                    Text(vpn.status == .connected ? formatUptime(vpn.uptimeSeconds) : "TUN VPN")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(Palette.textMuted)
                }

                Text(statusSubtitle)
                    .font(.system(size: 12.5))
                    .foregroundColor(Palette.textSecondary)
                    .padding(.top, 6)

                if let err = vpn.errorMessage {
                    Text(err)
                        .font(.system(size: 11.5))
                        .foregroundColor(Palette.dangerText)
                        .padding(.top, 6)
                }

                Button {
                    vpn.toggle()
                } label: {
                    Text(vpn.isConnected ? "Korumayı Durdur" : "Korumayı Başlat")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundColor(vpn.isConnected ? Palette.textPrimary : Palette.canvas)
                        .frame(maxWidth: .infinity)
                        .frame(height: 44)
                        .background(vpn.isConnected ? Palette.elevated : Palette.textPrimary)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(vpn.isConnected ? Palette.borderStrong : Color.clear, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .padding(.top, 16)
            }

            // 3-Card Minimal KPI Row
            HStack(spacing: 10) {
                KpiCard(label: "Bypass", value: "\(vpn.stats.bypassed_connections)")
                KpiCard(label: "Direkt", value: "\(vpn.stats.direct_connections)")
                KpiCard(label: "Trafik", value: formatBytes(vpn.stats.bytes_tx + vpn.stats.bytes_rx))
            }

            // Quick ISP Profile Selector
            ShadcnCard {
                Text("ISS Profili")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(Palette.textSecondary)
                    .padding(.bottom, 8)

                SegmentedBar(
                    items: [
                        ("auto", "Otomatik"),
                        ("turk-telekom", "TTNet"),
                        ("superonline", "Superonline"),
                        ("turknet", "TurkNet"),
                    ],
                    selection: Binding(
                        get: { vpn.config.profile },
                        set: { next in
                            var cfg = vpn.config
                            cfg.profile = next
                            vpn.updateConfig(cfg)
                        }
                    )
                )
            }

            // Interactive Diagnostics Row Card
            Button {
                showDiagnostics = true
                vpn.runDiagnostics()
            } label: {
                ShadcnCard {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Bağlantı ve DPI Testi")
                                .font(.system(size: 13.5, weight: .medium))
                                .foregroundColor(Palette.textPrimary)
                            Text("ISS engelini ve şifreli DNS durumunu test et")
                                .font(.system(size: 11.5))
                                .foregroundColor(Palette.textMuted)
                        }
                        Spacer()
                        Text("Test Et")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(Palette.textPrimary)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(Palette.elevated)
                            .overlay(
                                RoundedRectangle(cornerRadius: 6)
                                    .stroke(Palette.borderStrong, lineWidth: 1)
                            )
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                    }
                }
            }
            .buttonStyle(.plain)
        }
    }

    private var statusDotColor: Color {
        switch vpn.status {
        case .connected: return Palette.emerald
        case .connecting, .reasserting: return Color.yellow
        default: return Color(red: 82 / 255, green: 82 / 255, blue: 91 / 255)
        }
    }

    private var statusHeadline: String {
        switch vpn.status {
        case .connected: return "Koruma Aktif"
        case .connecting, .reasserting: return "Bağlanıyor..."
        default: return "Koruma Kapalı"
        }
    }

    private var statusSubtitle: String {
        if vpn.status == .connected {
            return "\(dohLabel(vpn.config.doh)) DoH  •  RFC-uyumlu TLS bölme aktif"
        }
        return "\(dohLabel(vpn.config.doh)) DoH ve akıllı DPI bypass başlatılmaya hazır."
    }

    // MARK: - Tab 2: Sites

    private var sitesTab: some View {
        VStack(alignment: .leading, spacing: 12) {
            SegmentedBar(
                items: [(true, "Hızlı Bypass"), (false, "Muaf (Direkt)")],
                selection: $siteModeForce
            )

            Text(
                siteModeForce
                    ? "İlk bağlantıda beklemeden bypass uygulanır. Diğer engelli siteler otomatik kurtarılır."
                    : "Bu sitelere hiçbir zaman dokunulmaz (e-Devlet, banka, yerel ağ vb.)."
            )
            .font(.system(size: 12))
            .foregroundColor(Palette.textMuted)

            ShadcnCard {
                HStack(spacing: 8) {
                    TextField("domain.com ekle...", text: $newDomain)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled(true)
                        .font(.system(size: 13))
                        .foregroundColor(Palette.textPrimary)
                        .padding(.horizontal, 11)
                        .frame(height: 38)
                        .background(Palette.track)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Palette.border, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .onSubmit { addDomain() }

                    Button(action: addDomain) {
                        Text("Ekle")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundColor(Palette.canvas)
                            .frame(width: 68, height: 38)
                            .background(Palette.textPrimary)
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                    .buttonStyle(.plain)
                }

                HairlineDivider()

                let list = siteModeForce ? vpn.config.forceDomains : vpn.config.exemptDomains
                if list.isEmpty {
                    Text("Liste boş.")
                        .font(.system(size: 12.5))
                        .foregroundColor(Palette.textMuted)
                } else {
                    VStack(spacing: 7) {
                        ForEach(list, id: \.self) { domain in
                            HStack {
                                Text(domain)
                                    .font(.system(size: 12.5, design: .monospaced))
                                    .foregroundColor(Palette.textPrimary)
                                Spacer()
                                Button {
                                    removeDomain(domain)
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 11, weight: .semibold))
                                        .foregroundColor(Palette.textMuted)
                                        .padding(6)
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 5)
                            .background(Palette.elevated)
                            .overlay(
                                RoundedRectangle(cornerRadius: 7)
                                    .stroke(Palette.border, lineWidth: 1)
                            )
                            .clipShape(RoundedRectangle(cornerRadius: 7))
                        }
                    }
                }
            }

            Button {
                var cfg = vpn.config
                cfg.forceDomains = AppConfig.defaultForceDomains
                cfg.exemptDomains = AppConfig.defaultExemptDomains
                vpn.updateConfig(cfg)
            } label: {
                Text("Varsayılan Listelere Sıfırla")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundColor(Palette.textSecondary)
                    .frame(maxWidth: .infinity)
                    .frame(height: 38)
                    .background(Palette.card)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(Palette.border, lineWidth: 1)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            .buttonStyle(.plain)
        }
    }

    private func addDomain() {
        let clean = newDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !clean.isEmpty else { return }
        var cfg = vpn.config
        if siteModeForce {
            if !cfg.forceDomains.contains(clean) { cfg.forceDomains.append(clean) }
        } else {
            if !cfg.exemptDomains.contains(clean) { cfg.exemptDomains.append(clean) }
        }
        newDomain = ""
        vpn.updateConfig(cfg)
    }

    private func removeDomain(_ domain: String) {
        var cfg = vpn.config
        if siteModeForce {
            cfg.forceDomains.removeAll { $0 == domain }
        } else {
            cfg.exemptDomains.removeAll { $0 == domain }
        }
        vpn.updateConfig(cfg)
    }

    // MARK: - Tab 3: Settings

    private var settingsTab: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionHeader(title: "MOTOR & DNS")
            ShadcnCard {
                Text("Çalışma Modu")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(Palette.textSecondary)
                    .padding(.bottom, 8)

                SegmentedBar(
                    items: [
                        ("smart-auto", "Akıllı Oto"),
                        ("always-desync", "Her Zaman"),
                        ("list-only", "Liste"),
                    ],
                    selection: Binding(
                        get: { vpn.config.mode },
                        set: { next in
                            var cfg = vpn.config
                            cfg.mode = next
                            vpn.updateConfig(cfg)
                        }
                    )
                )

                HairlineDivider()

                Text("Şifreli DNS (DoH)")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(Palette.textSecondary)
                    .padding(.bottom, 8)

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 86), spacing: 7)], spacing: 7) {
                    ForEach(["cloudflare", "quad9", "google", "ad-guard", "system"], id: \.self) { id in
                        ChoiceChip(label: dohLabel(id), selected: vpn.config.doh == id) {
                            var cfg = vpn.config
                            cfg.doh = id
                            vpn.updateConfig(cfg)
                        }
                    }
                }

                HairlineDivider()

                Text("Tüm ISS Profilleri")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundColor(Palette.textSecondary)
                    .padding(.bottom, 8)

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 94), spacing: 7)], spacing: 7) {
                    ForEach(
                        ["auto", "turk-telekom", "superonline", "turknet", "kablonet", "vodafone", "safe"],
                        id: \.self
                    ) { id in
                        ChoiceChip(label: profileLabel(id), selected: vpn.config.profile == id) {
                            var cfg = vpn.config
                            cfg.profile = id
                            vpn.updateConfig(cfg)
                        }
                    }
                }
            }

            SectionHeader(title: "AĞ")
                .padding(.top, 4)

            ShadcnCard {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("QUIC → TCP Koruması")
                            .font(.system(size: 13.5, weight: .medium))
                            .foregroundColor(Palette.textPrimary)
                        Text("HTTP/3 takılmalarını önler")
                            .font(.system(size: 11.5))
                            .foregroundColor(Palette.textMuted)
                    }
                    Spacer()
                    Toggle(
                        "",
                        isOn: Binding(
                            get: { vpn.config.blockQuic },
                            set: { next in
                                var cfg = vpn.config
                                cfg.blockQuic = next
                                vpn.updateConfig(cfg)
                            }
                        )
                    )
                    .labelsHidden()
                    .tint(Palette.emerald)
                }
            }
        }
    }

    // MARK: - Inline Diagnostics View

    private var diagnosticsView: some View {
        ShadcnCard {
            HStack {
                Text("ISS & DPI Tanı Testi")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundColor(Palette.textPrimary)
                Spacer()
                Button {
                    showDiagnostics = false
                } label: {
                    Text("Kapat")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(Palette.textSecondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(Palette.elevated)
                        .overlay(
                            RoundedRectangle(cornerRadius: 6)
                                .stroke(Palette.border, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                }
                .buttonStyle(.plain)
            }

            HairlineDivider()

            if vpn.diagBusy {
                VStack(spacing: 12) {
                    ProgressView()
                        .tint(Palette.textPrimary)
                    Text("DoH ve DPI stratejileri canlı test ediliyor...")
                        .font(.system(size: 12.5))
                        .foregroundColor(Palette.textSecondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 36)
            } else if let report = vpn.diagReport {
                HStack {
                    StatusTag(
                        text: report.doh_working ? "DoH ÇALIŞIYOR" : "DoH HATA",
                        fg: report.doh_working ? Palette.emeraldText : Palette.dangerText,
                        bg: report.doh_working ? Palette.emeraldSoft : Palette.dangerSoft
                    )
                    Spacer()
                    StatusTag(
                        text: "Önerilen: \(profileLabel(report.recommended_profile))",
                        fg: Palette.textPrimary,
                        bg: Palette.elevated
                    )
                }
                .padding(.bottom, 12)

                ForEach(report.results) { dom in
                    Text(dom.domain)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(Palette.textPrimary)
                        .padding(.bottom, 4)

                    VStack(spacing: 5) {
                        ForEach(dom.probes) { p in
                            HStack(spacing: 8) {
                                StatusTag(
                                    text: p.success ? "OK" : "ENGEL",
                                    fg: p.success ? Palette.emeraldText : Palette.dangerText,
                                    bg: p.success ? Palette.emeraldSoft : Palette.dangerSoft
                                )
                                Text(p.strategy)
                                    .font(.system(size: 11.5, design: .monospaced))
                                    .foregroundColor(Palette.textSecondary)
                                Spacer()
                                Text("\(p.latency_ms) ms")
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundColor(Palette.textMuted)
                            }
                        }
                    }
                    HairlineDivider()
                }

                Button {
                    var cfg = vpn.config
                    cfg.profile = report.recommended_profile
                    vpn.updateConfig(cfg)
                    showDiagnostics = false
                } label: {
                    Text("Önerilen Profili Uygula (\(profileLabel(report.recommended_profile)))")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(Palette.canvas)
                        .frame(maxWidth: .infinity)
                        .frame(height: 42)
                        .background(Palette.textPrimary)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)
                .padding(.top, 4)
            }
        }
    }
}
