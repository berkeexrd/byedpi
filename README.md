# ByeDPI Rust

**Windows**, **Linux** ve **Android** için tek bir saf Rust çekirdeğiyle geliştirilmiş; **RFC-uyumlu**, **sitelerin CSS/tasarımlarını bozmayan**, **internet hızını ve oyun ping'ini etkilemeyen**, sürücüsüz yeni nesil DPI bypass ve şifreli DNS (DoH) paketi.

---

## Öne Çıkan Özellikler

- **Akıllı Otomatik Mod (`smart-auto`):** Normal sitelere ve CDN'lere (CSS/JS/font) hiç dokunmaz. Yalnızca DPI engeli (TCP RST, anlık EOF, zaman aşımı, sahte TLS Alert veya BTK/ISS engel sayfası) tespit edilen domainlerde **%100 RFC-uyumlu TLS Record Split** uygular ve sonucu kalıcı diske (`learned_domains.json`) kaydeder.
- **Modern Chrome/Edge Post-Quantum (`ML-KEM-768`) Desteği:** 1.8–2 KB boyutundaki parçalı TLS 1.3 `ClientHello` paketlerini eksiksiz birleştirip SNI sınırından böler.
- **Sıfır Hız & Ping Kaybı:** Bölme işlemi sadece bağlantının ilk paketinde yapılır; `ServerHello` geldiği anda 64 KB tamponlu doğrudan çift yönlü akışa (`copy_bidirectional`) geçer. Kernel sürücüsü (`WinDivert`) olmadığı için **Valorant Vanguard / EAC / BattlEye** ile çakışmaz.
- **Singleflight DoH (Şifreli DNS):** Tarayıcı aynı siteye 20 paralel bağlantı açsa bile yalnızca **1** DoH sorgusu gönderir. Cloudflare, Quad9, Google ve AdGuard arasında otomatik yedekleme yapar.
- **Çökme/Kapatma Korumalı Sistem Proxy:** Windows `SetConsoleCtrlHandler` + yedek dosyası sayesinde pencere `X` ile kapatılsa veya ani kesinti olsa dahi Windows proxy ayarları takılı kalmaz.
- **Modern Koyu `egui` Masaüstü Uygulaması + Sistem Tepsisi (Tray):** Genel Bakış, Canlı Akış & Önbellek, Domain Kuralları, Canlı ISS Tanı Testi ve Ayarlar ekranlarıyla tam kontrol.

---

## Paket Yapısı

| Dizin | Açıklama |
|---|---|
| `crates/core` | Saf Rust çekirdek motor (TLS/SNI parser, DPI desync, singleflight DoH, SmartAuto, SOCKS5+HTTP proxy, crash-safe sysproxy, kalıcı ayar & önbellek) |
| `crates/gui` | Modern koyu `egui` masaüstü uygulaması (`byedpi-gui`) + Windows Sistem Tepsisi (Tray) |
| `crates/cli` | Hafif CLI ve arka plan servisi (`byedpi`) |
| `crates/ffi` | C ABI ve Android JNI köprüsü (`libbyedpi_ffi.so`) |
| `android/` | Rootsuz Android 10+ `VpnService` + Jetpack Compose uygulaması |
| `packaging/linux/` | Linux `systemd` kullanıcı servisi, `.desktop` başlatıcı ve kurulum betiği |

---

## Kullanım

### 1. Masaüstü Uygulaması (`egui` GUI — Windows & Linux)
```bash
cargo build --release -p byedpi-gui
./target/release/byedpi-gui
```
- Açılışta otomatik koruma başlatmak için: `byedpi-gui --start`
- Tepside gizli başlatmak için: `byedpi-gui --autostart-minimized`

### 2. Komut Satırı (`CLI`)
```bash
cargo build --release -p byedpi

# Canlı ISS DPI & DoH testi (en uygun profili otomatik önerir)
./target/release/byedpi --test

# Otomatik sistem proxy ile başlat (Ctrl+C veya X ile kapatınca proxy'yi geri yükler)
./target/release/byedpi --system-proxy

# Belirli ISS profili
./target/release/byedpi --profile superonline --system-proxy
./target/release/byedpi --profile turk-telekom --system-proxy

# Acil durum proxy sıfırlama / önbellek temizleme / başlangıç ayarı
./target/release/byedpi --restore-proxy
./target/release/byedpi --clear-cache
./target/release/byedpi --autostart on
```

### 3. Linux Kurulumu (CLI + GUI + `systemd`)
```bash
chmod +x packaging/linux/install-linux.sh
./packaging/linux/install-linux.sh
```

### 4. Android Derlemesi (`android/`)
```bash
rustup target add aarch64-linux-android armv7-linux-androideabi
cargo install cargo-ndk
# Windows:
.\android\build-rust.ps1
# Linux/macOS:
./android/build-rust.sh
```
Ardından `android/` klasörünü Android Studio ile açıp APK olarak derleyebilirsiniz (root gerektirmez).
