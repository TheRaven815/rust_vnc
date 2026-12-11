<div align="center">

<img src="packaging/assets/rustvnc.png" alt="RustVNC Logosu" width="96" height="96" />

# RustVNC

**Modern, %100 Saf Rust, Çapraz Platform VNC İstemcisi ve Yerleşik VNC Sunucusu**

[![English](https://img.shields.io/badge/Language-English-2F6FED?style=for-the-badge)](README.md)
[![Türkçe](https://img.shields.io/badge/Dil-T%C3%BCrk%C3%A7e-E0823D?style=for-the-badge)](README.tr.md)

<br />

[![CI](https://github.com/TheRaven815/rust_vnc/actions/workflows/ci.yml/badge.svg)](https://github.com/TheRaven815/rust_vnc/actions/workflows/ci.yml)
[![Rust 1.95+](https://img.shields.io/badge/Rust-1.95%2B%20(Edition%202024)-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Lisans: MIT OR Apache-2.0](https://img.shields.io/badge/Lisans-MIT%20OR%20Apache--2.0-10B981.svg)](LICENSE-MIT)
[![Güvenli Bellek](https://img.shields.io/badge/Core-forbid(unsafe__code)-0EA5E9)](Cargo.toml)
[![Platformlar](https://img.shields.io/badge/Platformlar-Windows%20%7C%20Linux%20%7C%20macOS-475569)](#hızlı-başlangıç)

<br />

<img src="docs/assets/hero-banner.jpg" alt="RustVNC Uzak Masaüstü Görseli" width="960" />

</div>

---

## Genel Bakış

**RustVNC** (`rustvnc` & `rustvnc-server`), varsayılan olarak **%100 saf Rust** ile yazılmış, derleme için CMake, NASM veya OpenSSL gerektirmeyen yüksek performanslı ve güvenlik odaklı bir uzak masaüstü uygulamasıdır. `winit`, `wgpu` ve `egui` üzerine kurulu modern arayüzüyle GPU hızlandırmalı çoklu oturum yönetimi, kurumsal şifreleme (`VeNCrypt` TLS 1.3, `RA256`/`RA2`, Apple `ARD`) ve yerleşik VNC sunucusunu modüler bir Cargo workspace içinde bir araya getirir.

| Temel İlke | Pratikte Ne Sağlar? |
| :--- | :--- |
| **Varsayılan %100 Saf Rust** | Windows, Linux ve macOS'ta harici C bağımlılığı olmadan tek `cargo build` ile derlenir (`rustls`, `zlib-rs`, `zune-jpeg`, `jpeg-encoder`). Opsiyonel `turbojpeg` / `h264` feature'ları desteklenir. |
| **Bellek ve Süreç Güvenliği** | Tüm 9 protokol, kodek, kripto, ayar, IPC ve arayüz crate'inde `#![forbid(unsafe_code)]` zorunludur. OS FFI çağrıları yalnızca `rfb-hardening` ve `rfb-server` içinde izole edilir. |
| **GPU Hızlandırmalı Arayüz** | Kirli bölge (`Region`) bazlı `wgpu` doku güncellemeleri, hibrit sekme + bağımsız çoklu monitör pencereleri, SQLite önbellekli önizlemeler ve uyarlanabilir `QualSelector`. |
| **İstemci + Yerleşik Sunucu** | Tüm standart VNC sunucularına bağlanın **ve** uygulamadaki **Bu Cihaz** panelinden ya da bağımsız `rustvnc-server` CLI / Windows Servisi ile kendi ekranınızı güvenle paylaşın. |

---

## Öne Çıkan Özellikler

### Masaüstü İstemcisi (`rustvnc`)
- **Modern Çoklu Oturum Arayüzü:** Favoriler, etiketler, arama, yerel ağda mDNS/Bonjour keşfi (`_rfb._tcp.local.`), SQLite önbellekli masaüstü önizlemeleri, hibrit sekme çubuğu + ayrılabilir OS pencereleri (`MultiSurface`), tam **Türkçe / İngilizce** dil desteği ve koyu/açık tema.
- **Yüksek Verimli Saf Rust Kodekleri:** `Tight` + `zune-jpeg`, `ZRLE`, `TRLE`, `Zlib`, `ZlibHex`, `Hextile`, `CoRRE`, `RRE`, `CopyRect`, `Raw` ve takılabilir decoder destekli H.264/OpenH264 Annex-B çerçeveleme.
- **Düşük Gecikmeli Kare Akışı:** Adanmış CPU decode iş parçacığı, `Fence` RTT ölçümü, `ContinuousUpdates`, `ExtendedDesktopSize`, `ClientRedirect (-311)` yönlendirme onayı ve hızlı `BGRA`/`RGBA`/`RGB565` piksel dönüşümü.
- **Zengin Üretkenlik Araçları:**
  - **Pano Senkronizasyonu:** Çift yönlü `ExtendedClipboard` + yankı engellemeli klasik Latin-1/UTF-8 pano aktarımı.
  - **Canlı Ses Çıkışı:** QEMU Audio (`-259`), kilit-güvenli halka tampon, doğrusal yeniden örnekleyici ve Windows/macOS üzerinde canlı `cpal` hoparlör çıkışı.
  - **Ekran Kaydı:** Uyarlanabilir bitrate kalite kontrollü saf Rust **MJPEG** ve **Raw BGR24** RIFF/AVI video kaydedici.
  - **İş Birliği ve Araçlar:** Dosya Yöneticisi, canlı Sohbet paneli, ekran üzeri Çizim/İşaretleme, Uzak Yazdırma (`RemotePrinting -322`), XVP güç kontrolü, Sistem Tepsisi (System Tray) ve tek örnekli `rustvnc://` URI / `.vnc` dosya açma.
- **Esnek Ağ ve Proxy Desteği:** Doğrudan TCP, HTTP `CONNECT`, SOCKS5, **Windows WinHTTP** otomatik sistem proxy çözümlemesi (WPAD/PAC ve IE ayarları) ve Reverse VNC (`rustvnc listen`).

### Yerleşik VNC Sunucusu (`rustvnc-server` & Uygulama İçi "Bu Cihaz")
- **Çapraz Platform Ekran Yakalama ve Girdi:** Windows DXGI Desktop Duplication / GDI + Türkçe/Unicode uyumlu `SendInput`, ayrıca C bağımlılığı olmayan Linux/macOS yakalama (`grim`/`import`/`screencapture`) ve girdi (`xdotool`/`ydotool`) bağdaştırıcıları.
- **Varsayılan Şifreli Erişim:** `VeNCrypt` TLS 1.3 (`X509Plain`, `TLSPlain`), `RA256` (RSA-2048 + AES-256-EAX) ve isteğe bağlı `VncAuth` desteği.
- **Erişim Kontrolü ve Gizlilik Modu:** Rol Tabanlı Erişim Kontrolü (`Admin`, `Standard`, `ViewOnly`, `InputOnly`), etkileşimli `AllowConnection` bağlantı onay penceresi, 9 haneli **Code Connect** tek kullanımlık kod üretimi ve **özel JPEG perde görseli** destekli Windows Gizlilik Modu (`WDA_EXCLUDEFROMCAPTURE`).
- **Kurumsal Barındırma:** Yönetici yetkisi gerektirmeyen Kullanıcı Modu'nda veya Win32 SCM üzerinden **Windows Session 0 Servisi** + Named Pipe Broker mimarisiyle çalışabilir.

---

## Güvenlik ve Sertleştirme

<div align="center">
  <img src="docs/assets/security-stack.svg" alt="RustVNC Çok Katmanlı Güvenlik Mimarisi" width="960" />
</div>

- **TOFU Sunucu Kimlik Doğrulama (`SecVerifier`):** Her RSA/X.509 sunucu anahtarı SHA-256 + 6 kelimelik parmak izi ile doğrulanır; anahtar değiştiğinde MITM saldırısına karşı bağlantı anında kesilir (`DeviceIdentityChanged`).
- **Sıfırlanan Sırlar (`zeroize`):** Parolalar işletim sistemi kasasında (Windows Credential Manager, macOS Keychain, Linux Secret Service) veya otomatik kilitlemeli isteğe bağlı **Argon2id + AES-256-GCM Ana Parola Kasası**nda saklanır.
- **İşletim Sistemi Süreç Sertleştirmesi (`rfb-hardening`):** Açılışta Windows DEP, ASLR, sıkı handle kontrolü ve ACG (Linux'ta Landlock + seccomp-bpf) politikalarını uygular; Ed25519 imzalı güncelleme doğrulaması ve tek tıkla sırları maskelenmiş Tanılama ZIP paketi sunar.

---

## Sunucu Uyumluluk Matrisi

| Sunucu | RFB Sürümü | Desteklenen Güvenlik Tipleri | Piksel Kodekleri |
| :--- | :---: | :--- | :--- |
| **RealVNC Server** | `3.8` *(5.x/6.x'ten sorunsuz düşürme)* | `RA256`, `RA2`, `VeNCrypt` | `Tight`, `ZRLE`, `TRLE`, `Hextile`, `CopyRect`, `Raw` |
| **WayVNC** *(wlroots / Raspberry Pi)* | `3.8` | `VeNCrypt` TLS, `RA256`, `VncAuth`, `None` | `Tight` + JPEG, `ZRLE`, `Hextile`, `Raw` |
| **TigerVNC** *(`Xvnc` / `x0vncserver`)* | `3.8` | `VeNCrypt` (`TLS*`/`X509*`), `RA2`/`RA256`, `VncAuth` | `Tight`, `ZRLE`, `TRLE`, `Hextile`, `CopyRect`, `Raw` |
| **TightVNC** | `3.8` | `VncAuth`, `None` | `Tight` + JPEG, `Hextile`, `CopyRect`, `CoRRE`, `RRE`, `Raw` |
| **x11vnc** | `3.8` | `VeNCrypt`, `VncAuth`, `None` | `Tight`, `ZRLE`, `Zlib`, `ZlibHex`, `Hextile`, `Raw` |
| **QEMU VNC** | `3.8` | `VeNCrypt` TLS/X.509, `VncAuth`, `None` | `Tight`, `ZRLE`, `Hextile`, `Raw` + QEMU Ses/Tuş/LED |
| **Apple Screen Sharing** | `3.8` | `ARD / DH (30)`, `VncAuth` | `ZRLE`, `Zlib`, `Hextile`, `Raw` |

> Detaylı uyumluluk tablosu için [`docs/COMPATIBILITY_MATRIX.md`](docs/COMPATIBILITY_MATRIX.md) ve tel protokolü notları için [`docs/RA2_RA256_PROTOCOL.md`](docs/RA2_RA256_PROTOCOL.md) belgelerine göz atabilirsiniz.

---

## Mimari

<div align="center">
  <img src="docs/assets/architecture.svg" alt="RustVNC 11 Crate Modüler Mimari" width="960" />
</div>

<details>
<summary><strong>11 Cargo workspace crate'inin tamamını incele</strong></summary>

| Crate | Unsafe Politikası | Sorumluluk Alanı |
| :--- | :---: | :--- |
| `rfb-core` | `forbid` | RFB 3.3–3.8 protokol tipleri, güvenlik/encoding kimlikleri, `PixelFormat`, hata modeli |
| `rfb-transport` | `forbid` | Asenkron TCP, HTTP `CONNECT` & SOCKS5 proxy, Reverse VNC dinleyici, mDNS keşfi |
| `rfb-crypto` | `forbid` | `VeNCrypt` TLS/X.509 (`rustls`), `RA2`/`RA256` (RSA + AES-EAX), Apple `ARD`, `VncAuth`, `SecVerifier` |
| `rfb-decode` | `forbid` | Saf Rust çözücüler (`Tight`/JPEG, `ZRLE`, `TRLE`, `Zlib`, `ZlibHex`, `Hextile`, `CoRRE`, `RRE`, `H264`) |
| `rfb-framebuffer` | `forbid` | Kirli bölge destekli RGBA tamponu, hızlı piksel dönüşümü, güvenli `CopyRect` |
| `rfb-config` | `forbid` | Öncelikli ayar kayıt defteri, SQLite deposu, `.vnc` ayrıştırıcı, OS Keyring, Argon2id kasası, Ed25519 güncelleyici |
| `rfb-ipc` | `forbid` | `EventBus`, tek örnekli yerel IPC, `rustvnc://` URI ayrıştırıcı, halka tamponlu yapısal loglama |
| `rfb-client` | `forbid` | Asenkron oturum durum makinesi, akış kontrolü (`Fence`, `ContinuousUpdates`), imleç ve pano yöneticileri |
| `rfb-app` | `forbid` | Masaüstü arayüz (`winit` + `wgpu` + `egui`), CLI, canlı ses, MJPEG kaydedici, yazdırma, sistem tepsisi, sunucu paneli |
| `rfb-hardening` | `deny` *(izole FFI)* | Windows Süreç Sertleştirmesi, Linux Landlock/seccomp-bpf, Windows WinHTTP proxy çözümleyici |
| `rfb-server` | `deny` *(izole FFI)* | Yerleşik VNC sunucusu (`rustvnc-server`), ekran yakalama ve girdi enjeksiyonu, RBAC, Gizlilik Modu, Win32 Servisi |

</details>

---

## Hızlı Başlangıç

### Gereksinimler
- **Rust `1.95+`** (Edition 2024) — [rustup.rs](https://rustup.rs/) üzerinden kurabilirsiniz.
- Varsayılan derleme için ek C/C++ aracı gerekmez (`cargo build` doğrudan çalışır).

### İstemciyi Derleme ve Çalıştırma (`rustvnc`)

```bash
# Depoyu klonlayın
git clone https://github.com/TheRaven815/rust_vnc.git
cd rust_vnc

# Masaüstü Adres Defteri arayüzünü başlatın
cargo run --release -p rfb-app

# Bir VNC sunucusuna doğrudan bağlanın
cargo run --release -p rfb-app -- connect 192.0.2.10:5900 --encryption always-maximum

# .vnc profili veya rustvnc:// URI ile açın (tek örnekli IPC destekli)
cargo run --release -p rfb-app -- open "rustvnc://192.0.2.10:5900?encryption=PreferOn"

# Gelen Reverse VNC sunucu bağlantısı için dinlemeye geçin
cargo run --release -p rfb-app -- listen --bind 0.0.0.0:5500

# Yerel ağdaki VNC sunucularını mDNS / Bonjour ile keşfedin
cargo run --release -p rfb-app -- discover --timeout-secs 3

# Sırları maskelenmiş Tanılama ZIP paketi dışa aktarın
cargo run --release -p rfb-app -- diagnostics
```

### Bağımsız VNC Sunucusunu Çalıştırma (`rustvnc-server`)

```bash
# Etkileşimli bağlantı onayı ve gizlilik moduyla şifreli VNC sunucusu başlatın
cargo run --release -p rfb-server -- run \
  --bind 0.0.0.0:5900 \
  --username admin \
  --password "degistirin" \
  --require-approval \
  --privacy-mode
```

### Kalite Kontrolleri ve Testler

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

---

## Dokümantasyon

| Belge | Açıklama |
| :--- | :--- |
| [Kullanım Kılavuzu](docs/USER_GUIDE.md) | Arayüz rehberi, kısayollar, CLI komutları, `.vnc` dosyaları ve URI kullanımı |
| [Uyumluluk Matrisi](docs/COMPATIBILITY_MATRIX.md) | Desteklenen VNC sunucuları, güvenlik tipleri, kodekler ve RFB uzantıları |
| [RA2 / RA256 Tel Protokolü](docs/RA2_RA256_PROTOCOL.md) | RSA-AES (`RA2`/`RA256`) ve `VeNCrypt 0.2` el sıkışma teknik notları |
| [Geliştirici Kılavuzu](docs/DEVELOPER_GUIDE.md) | Workspace kuralları, fuzzing (`cargo-fuzz`) ve canlı sunucu testleri |
| [Performans Ölçümleri](docs/PERFORMANCE_BENCHMARKS.md) | Criterion benchmark paketleri ve decoder performans profili |
| [Paketleme ve İmzalama](docs/RELEASE_AND_SIGNING.md) | MSI / `.deb` / `.rpm` / AppImage / Flatpak / `.dmg` paketleme ve Ed25519 güncellemeleri |
| [Uygulama Planı](RUST_VNC_PLAN.md) | Mimari kararlar ve faz kontrol listesi |

---

## Katkıda Bulunma ve Lisans

Katkılarınız, hata bildirimleriniz ve pull request'leriniz her zaman memnuniyetle karşılanır. Değişiklik göndermeden önce `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings` ve `cargo test --workspace` kontrollerinin geçtiğinden emin olun.

Proje, tercihinize göre aşağıdaki lisanslardan biri altında çift lisanslıdır:
- **MIT Lisansı** ([LICENSE-MIT](LICENSE-MIT))
- **Apache Lisansı, Sürüm 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
