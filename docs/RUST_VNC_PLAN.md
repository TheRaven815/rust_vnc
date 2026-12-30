# Rust VNC (RealVNC Connect Mimarisiyle) — Öncelik Sıralı Detaylı Uygulama Planı

> **Amaç:** RealVNC Connect'in çalışma mantığını esas alarak; **herhangi bir bilindik VNC sunucusuna** (`TigerVNC`, `TightVNC`, `x11vnc`, `QEMU` ve **mevcut `RealVNC Server`**) doğrudan bağlanabilen, **saf Rust** ile yazılmış modern, güvenli, modüler ve yüksek performanslı bir **VNC Viewer** geliştirmek (bulut/relay ve server tarafları ileriki opsiyonel fazlardır).
> **Durum:** Bu dosya projenin ilk planıdır ve yalnızca geçmişi gösterir. Burada adı geçen bazı parçalar (aracı, bulut ajanı, H.264, imzalı `.pkg`) sonradan kaldırıldı. Güncel yapı için [DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md) dosyasına bakın.

---

## 0. Kesinleştirilen Proje Kararları (P0 Öncesi Onaylandı)

| Karar Alanı | Seçilen Tercih | Plan ve Mimariye Etkisi |
|---|---|---|
| **Ürün Kapsamı** | **VNC Viewer** (tüm bilindik sunucular + **mevcut RealVNC Server** doğrudan uyumluluğu) | Öncelik tamamen Viewer kalitesi ve sunucu uyumluluğunda; `rfb-cloud-server` (P5) ve `rfb-server` (P6) opsiyonel gelecek fazlardır |
| **Proje / Binary / URI Adı** | Geçici olarak **`rustvnc`** (`rustvnc://`) | Yayın öncesi tescilli marka içermeyen nihai ürün adına kolayca geçirilebilir şekilde sabitler tek noktada tanımlanır |
| **GUI Çerçevesi** | **`winit` + `wgpu` + `egui`** | Sıfır WebView/Flutter köprü maliyeti; kirli bölge (`Region`) bazlı doğrudan GPU `wgpu::Texture` güncellemesi |
| **Çoklu Oturum Modeli** | **Hibrit (Sekmeli + Ayrı Pencereye Ayırma / Detach)** | Varsayılan olarak sekmelerde açılır; kullanıcı istediği oturumu bağımsız OS penceresine ayırıp ikinci monitöre taşıyabilir |
| **Hedef Platform** | **Cross-platform mimari**, geliştirme ve ilk testler **Windows öncelikli** | Çekirdek crate'ler tamamen platform bağımsız; OS spesifik kısımlar (DPI, Keyring, WinHTTP proxy, keyboard grab) `#[cfg(target_os = "...")]` ile soyutlanır |
| **Lisans & Dağıtım** | **Açık Kaynak — Dual `MIT OR Apache-2.0`** | `deny.toml` (`cargo-deny`) yalnızca MIT/Apache-2.0/BSD/ISC/Zlib uyumlu bağımlılıklara izin verir (GPL/LGPL yasaklı) |
| **Saf Rust vs C Bağımlılık** | **Varsayılan %100 Saf Rust**; C hızlandırıcılar (`turbojpeg`, `h264`) opsiyonel Cargo feature | Sıfır CMake/NASM kurulum derdi; her makinede tek `cargo build` ile derlenir (`flate2/zlib-rs`, `zune-jpeg`/`jpeg-decoder`, `rustls`) |
| **Öncelik Sırası (Uyumluluk vs Encoding)** | **P1 MVP → P2 Güvenlik & RealVNC (`VeNCrypt` + `RA2/RA256`) → P3 Performans Encoding'ler & Pano** | Mevcut RealVNC Server ve şifreli kurumsal sunuculara en erken aşamada bağlanabilmek için güvenlik katmanı P2'ye çekildi |
| **Güvenlik & Sertifika Politikası** | **Akıllı Uyarı + TOFU (`SecVerifier`)** | Sunucunun en güçlü şifrelemesini seçer, ilk bağlantıda parmak izi onayı (TOFU) ister, şifresiz (`None`/`VncAuth`) sunucuda onay uyarısı gösterir |
| **Parola & Sır Saklama** | **OS Keyring (Windows Credential Manager) varsayılan + isteğe bağlı Master Password kasası** | Günlük kullanımda zahmetsiz OS kasası; ek koruma veya taşınabilirlik isteyenler için Argon2id + AES-256-GCM Master Password |
| **Klavye Kısayolları (Grab)** | **Tam ekranda uzak makineye yakala (`Alt+Tab`, `Win`), pencereli modda yerel OS'ta kalsın** | Toolbar/kısayol ile anlık açılıp kapatılabilir; pencereli modda da `Ctrl+Alt+Del` / `Alt+Tab` / `Win` butonları erişilebilir |
| **Test Sunucusu Ortamı** | Yerel/ağ test VNC sunucusu + CI için `tokio::io::duplex` mock harness | Birim/CI testleri tamamen offline mock sunucuyla çalışır; canlı interop testleri yerel/ağ VNC sunucularıyla yapılır |

---

## 1. Stratejik Mimari Kararlar ve Referans Eşlemesi

Planı uygulamaya başlamadan önce netleştirilmesi gereken temel mimari tasarım:

| RealVNC Connect 8.6.2 Bileşeni | Rust VNC Karşılığı | Neden Bu Tercih? |
|---|---|---|
| `rvncconnect.exe` (monolitik C++ `rvcore`) | Modüler Cargo Workspace (`rfb-core`, `rfb-transport`, `rfb-crypto`, `rfb-decode`, `rfb-framebuffer`, `rfb-config`, `rfb-ipc`, `rfb-cloud`, `rfb-server`) | Bağımsız test, fuzzing, sıfır döngüsel bağımlılık ve Viewer/Server kod paylaşımı |
| `flutter_windows.dll` + `app.so` (904 Dart dosyası) | **`winit` + `wgpu` + `egui`** (kesinleşti) | Tek native binary, sıfır Flutter/Dart köprü yükü, doğrudan GPU texture güncellemesi |
| `FlutterDesktopTextureRegistrar` (External Texture) | `wgpu::Texture` + kirli bölge (`Region`) bazlı `queue.write_texture` | 4K ekranda sadece değişen dikdörtgenleri GPU'ya yükleyerek düşük CPU/VRAM kullanımı |
| `AbComms` (Named Pipe IPC) | Tek süreçte `tokio::sync::mpsc` + `broadcast` Event/Command Bus; Server Service Mode'da Windows Named Pipe / Unix Domain Socket | Viewer'da sıfır serileştirme gecikmesi; Server Session-0↔User geçişinde gerçek IPC |
| `mbed TLS` + `NCrypt` + `CRYPT32` | `rustls` + `aes-gcm` + `rsa` + `ed25519-dalek` + `des` (sadece legacy VncAuth) + `zeroize` | Bellek güvenli, platform bağımsız modern kripto |
| Windows Registry + `SharedPreferences` + `.pkg` | Katmanlı `ConfigRegistry` (`priority: u8`) + `config.toml` + `sqlite` (adres defteri/önbellek) + OS Keyring (`keyring`) | Taşınabilir, yedeklenebilir, düz metin parola sızıntısı yok |
| `*.services.vnc.com` (Kapalı RealVNC Bulutu) | Kendi açık, self-host edilebilir Rust Relay/Directory/Auth/Code-Connect servisi (`axum` + `rustls`) | RealVNC bulut sunucuları `BIGFISH.PUB` ile imzalı ve kapalıdır; aynı **mimari mantık** kendi servisimizde kurulur |
| `LogDestMem` + syslog-benzeri log | `tracing` + açılış bellek tamponu (`VecDeque`) + dosyaya yazıcı (rotasyonlu) | Başlangıç hatalarını kaybetmeden yapısal loglama |
| Countly / Google Analytics | Varsayılan **kapalı**; yalnızca yerel tanılama + isteğe bağlı OpenTelemetry | Gizlilik öncelikli yaklaşım |

---

## 2. Başlamadan Önce Kritik Teknik Uyarılar ve Düzeltmeler

> [!IMPORTANT]
> Referans belgedeki statik analiz notları incelenirken, uygulama aşamasında ciddi hata doğurabilecek şu noktalar tespit edilmiştir — implementasyonda bunlara mutlaka uyulmalıdır:

1. **RFC 6143 `SetEncodings` Padding Hatası (Kritik!):** Referans belgenin §12.6 örneğinde `SetEncodings` mesajında 3 byte padding yazılmıştır; ancak RFC 6143 §7.5.2 (ve belgenin §7.5 tablosu) gereği **1 byte padding** vardır: `[u8: 2 (msg_type), u8: 0 (pad), u16: count, i32 * count]`. 3 byte padding tüm VNC sunucularıyla protokolü bozar.
2. **PixelFormat BGRA vs RGBA Kanal Sırası:** Little-endian sistemlerde `red_shift: 16, green_shift: 8, blue_shift: 0` bellekte `B, G, R, X` (BGRA) sırasındadır. `wgpu` / `egui` `Rgba8UnormSrgb` dokusu bekliyorsa ya `red_shift: 0, green_shift: 8, blue_shift: 16` istenmeli ya da `wgpu::TextureFormat::Bgra8UnormSrgb` kullanılmalıdır (ekstra CPU swizzle maliyeti sıfırlanır).
3. **`des` Crate API Sürümü:** `des = "0.8"` modern `cipher` trait'lerini (`des::cipher::{BlockEncrypt, KeyInit}`) kullanır (`block_cipher` eski sürümdür). Ayrıca VNC Auth parolası en fazla 8 byte'tır, kısa ise `0x00` ile doldurulur ve her byte bit-terslenir (`b.reverse_bits()`).
4. **Decompression Bomb & Bellek Güvenliği:** VNC sunucusu (veya kötü niyetli MITM) `width=65535, height=65535` veya 10 KB → 4 GB açılan Zlib/ZRLE paketi gönderebilir. Her decoder'da maksimum framebuffer boyutu, rect sınır kontrolü (`x + w <= fb_w`) ve `Take` ile sıkıştırma açma üst limiti zorunlu olmalıdır.
5. **Klavye ve Türkçe Karakterler (X11 KeySym):** RFB `KeyEvent` mesajı OS virtual-key değil **X11 KeySym** bekler. Windows'ta `winit` olaylarını X11 KeySym'e çevirirken:
   - Özel tuşlar (`Enter=0xFF0D`, `Shift_L=0xFFE1`, `Ctrl_L=0xFFE3`, `Alt_L=0xFFE9`, `Delete=0xFFFF`, `F1..F12=0xFFBE..0xFFC9`)
   - Türkçe karakterler (`ğ, Ğ, ş, Ş, ı, İ, ö, Ö, ü, Ü, ç, Ç`) için Unicode KeySym (`0x0100_0000 | char as u32`)
   - `AltGr` (Windows'ta `Ctrl+Alt` olarak raporlanır — yanlış `Ctrl` gönderilmemeli!) ve dead-key (`^`, `~`) yönetimi baştan tasarlanmalıdır.
6. **Kapalı RealVNC Uzantıları & Hukuki Hijyen:**
   - `RA2`/`RA4` kesin sayısal security type ID'leri ve KDF detayları, RFB 5/6 mesajları, `JRLE`/`ZRLE2` tile formatları referans belgede **[BİLİNMEYEN]** olarak işaretlenmiştir. Önce RFC 6143 + TigerVNC/VeNCrypt açık standartları eksiksiz kurulmalı; RealVNC'ye özgü uyumluluk ancak yasal/izinli test ortamında (kendi kurulu RealVNC Server + Wireshark) doğrulanarak opsiyonel eklenmelidir.
   - `RealVNC` ve `VNC` tescilli markalardır; ürün adı, dosya uzantısı, URI şeması ve sertifika alanları özgün seçilmelidir. Referans belgede belirtilen patentler (UK 2481870 / US 8760366 / EU 2652951) dikkate alınarak açık standartlara (RFC 6143, TLS 1.3, WebRTC/QUIC, açık codec'ler) bağlı kalınmalıdır.

---

## 3. Önerilen Workspace ve Crate Yapısı

```text
rust_vnc/
├── Cargo.toml                         # Workspace kök tanımı + ortak bağımlılıklar
├── rust-toolchain.toml                # Sabit MSRV & toolchain (stable + clippy + rustfmt)
├── deny.toml                          # Lisans & güvenlik politikası (cargo-deny)
├── crates/
│   ├── rfb-core/                      # Saf protokol: sabitler, codec, state machine, CloseReason, KeySym
│   ├── rfb-transport/                 # Async TCP/TLS/Proxy stream soyutlaması + framed I/O
│   ├── rfb-crypto/                    # VncAuth DES, VeNCrypt/TLS, RA2/RA256 (RealVNC/TigerVNC), TOFU/X.509, zeroize
│   ├── rfb-decode/                    # Raw, CopyRect, RRE, Hextile, Zlib, TRLE, ZRLE, Tight, JPEG, QualSelector
│   ├── rfb-framebuffer/               # PixelBuffer, Region (dirty rect), ColorConverter, BlankableBuffer
│   ├── rfb-config/                    # Priority tabanlı ConfigRegistry, .vnc parser, TOML/SQLite, OS Keyring, Ed25519 updater, diagnostics ZIP
│   ├── rfb-hardening/                 # OS süreç sertleştirme (Windows SetProcessMitigationPolicy, Linux Landlock/seccomp-bpf)
│   ├── rfb-ipc/                       # Command/Event kanalları, LogDestMem replay
│   ├── rfb-client/                    # Yüksek seviye Viewer oturum motoru (UI'dan bağımsız!)
│   ├── rfb-app/                       # Masaüstü GUI (winit + wgpu + egui) + CLI entrypoint
│   ├── rfb-cloud/                     # [Opsiyonel P5] Bootstrap, Auth, Directory, Presence, Code Connect istemcisi
│   ├── rfb-cloud-server/              # [Opsiyonel P5] Self-hosted Relay + Directory + Code Connect backend'i
│   └── rfb-server/                    # [Opsiyonel P6] Inbound VNC Server (gelecek ikinci ürün)
├── fuzz/                              # cargo-fuzz hedefleri (codec, zrle, tight, .vnc parser)
├── tests/                             # Entegrasyon ve TigerVNC/x11vnc interop testleri
└── docs/                              # Protokol notları, ADR'ler, mimari diyagramlar
```

> **Ekstra Önemli Mimari İyileştirme:** Referans belgedeki crate listesine ek olarak **`rfb-client`** (UI'dan tamamen bağımsız oturum yöneticisi / headless client) eklenmiştir. Böylece hem CLI/otomatik entegrasyon testleri GUI olmadan çalışır hem de ileride farklı bir arayüz (TUI, Web/WASM, mobil) eklemek kolaylaşır.

---

## 4. Öncelik Sırasına Göre Detaylı Uygulama Planı

### P0 — Temel Altyapı, Workspace, Kalite ve Test Ortamı (Kritik Başlangıç)

*Amaç: İlk satır protokol kodunu yazmadan önce temiz, tekrarlanabilir, test edilebilir bir Rust geliştirme zemini kurmak.*

- [x] **P0.1 — Proje Adı (`rustvnc`), Dual Lisans (`MIT OR Apache-2.0`) ve Marka Hijyeni:** Geçici ürün/binary adını `rustvnc` (URI: `rustvnc://`) olarak merkezi sabitlerle tanımla (`rfb_core::branding`); `LICENSE-MIT`, `LICENSE-APACHE` ve `README.md` dosyalarını oluştur.
- [x] **P0.2 — Cargo Workspace İskeleti (Varsayılan %100 Saf Rust):** Kök `Cargo.toml` dosyasını `resolver = "2"`, `license = "MIT OR Apache-2.0"`, saf Rust varsayılan bağımlılıkları (`winit`/`wgpu`/`egui`, `tokio`, `rustls`, `flate2/zlib-rs`, `zune-jpeg`) ve opsiyonel C hızlandırıcı feature flag'leriyle oluştur; çekirdek Viewer crate'lerini (`rfb-core`, `rfb-transport`, `rfb-crypto`, `rfb-decode`, `rfb-framebuffer`, `rfb-config`, `rfb-ipc`, `rfb-client`, `rfb-app`) ekle.
- [x] **P0.3 — Toolchain ve Kod Kalitesi Kuralları:** `rust-toolchain.toml`, `.editorconfig`, `rustfmt.toml` ve workspace seviyesinde sıkı `[workspace.lints.clippy]` kurallarını (`unwrap_used`/`expect_used` uyarısı, `pedantic` seçili kurallar, çekirdek crate'lerde `#![forbid(unsafe_code)]` + `unsafe_code = "deny"`) tanımla; Windows MSVC toolchain'ini (`rustc 1.98.1`, `x86_64-pc-windows-msvc`) doğrula.
- [x] **P0.4 — Güvenlik ve Lisans Denetimi (`cargo-deny`):** `deny.toml` dosyasında yalnızca `MIT`/`Apache-2.0`/`BSD`/`ISC`/`Zlib`/`Unicode-3.0` uyumlu açık kaynak lisanslarına izin ver (GPL/LGPL engelli); Windows + Linux GitHub Actions CI pipeline'ını (`.github/workflows/ci.yml`, `cargo-deny` dahil) oluştur. *(Not: Yerel çalıştırma için opsiyonel `cargo install cargo-deny cargo-audit cargo-nextest`.)*
- [x] **P0.5 — Yapısal Loglama ve `LogDestMem` Altyapısı (`rfb-ipc`):** `tracing` + `tracing-subscriber` ile RealVNC formatına uyumlu (`<level> <RFC3339> <host> <proc>[<pid>]: <target>: <msg>`) loglayıcı kur; açılışta dosya/UI loglayıcısı hazır olmadan önce üretilen olayları bellek kuyruğunda tutup replay eden `MemoryLogBuffer` yaz.
- [x] **P0.6 — Mock RFB Test Harness & Canlı Sunucu Profili:** CI'da offline çalışacak `tokio::io::duplex` tabanlı sahte RFB sunucusu (`crates/rfb-client/tests/mock_rfb_server.rs`) yaz; kullanıcının mevcut yerel/ağ VNC sunucularına (`RealVNC Server`, `TigerVNC`, vb.) karşı opsiyonel interop testlerini `#[ignore]` + ortam değişkeni (`VNC_TEST_HOST`, `VNC_TEST_PASS`) ile (`crates/rfb-client/tests/live_interop.rs`) çalıştırılabilir hale getir.

---

### P1 — MVP VNC Viewer: Çalışan RFB 3.3 / 3.7 / 3.8 İstemcisi (En Yüksek Öncelik)

*Amaç: Komut satırından gerçek bir VNC sunucusuna (`TigerVNC` / `x11vnc`) bağlanıp şifreli/şifresiz oturum açabilen, canlı ekranı gösteren ve fare/klavye gönderen ilk çalışan MVP'yi çıkarmak.*

#### P1.1 — `rfb-core`: Protokol Sabitleri, Veri Yapıları ve State Machine
- [x] **P1.1.1 — RFB Sabitleri ve Enum'lar:** Protokol versiyonları (`RfbVersion`: `V3_3`, `V3_7`, `V3_8`, ileriye dönük `V4/V5/V6`), Security Type ID'leri (`None=1`, `VncAuth=2`, `RA2=5`, `RA2ne=6`, `Tight=16`, `Ultra=17`, `TLS=18`, `VeNCrypt=19`, `DH=30`, `RA256=129`, `RAne256=130`), Client→Server ve Server→Client mesaj ID'leri, Encoding ve Pseudo-Encoding ID'lerini tip güvenli enum'lar olarak tanımla.
- [x] **P1.1.2 — `CloseReason` ve Hata Kataloğu:** `thiserror` ile RealVNC'nin `ConnClose` kataloğunu kapsayan kapsamlı `RfbError` ve `CloseReason` enum'larını oluştur (`NoSecurityTypes`, `AuthFailed`, `TooManyAttempts`, `ProtocolViolation`, `UnsupportedVersion`, `RemoteDisconnect`, `Timeout`, `DecompressionLimitExceeded` vb.).
- [x] **P1.1.3 — `PixelFormat` ve `ServerInit` / `ClientInit` Codec'i:** 16-byte `PixelFormat` encode/decode (big-endian alanlar, padding, doğrulama: `bpp ∈ {8, 16, 32}`, `depth <= bpp`), hazır profiller (`bgra8888`, `rgba8888`, `rgb565`, `rgb332`), `ServerInit` (framebuffer genişlik/yükseklik + `PixelFormat` + desktop adı) ve `ClientInit` (`shared_flag`).
- [x] **P1.1.4 — C2S ve S2C Mesaj Codec'leri (RFC 6143 Uyumlu):**
  - Client → Server: `SetPixelFormat (0)`, `SetEncodings (2 — DİKKAT: 1 byte padding!)`, `FramebufferUpdateRequest (3)`, `KeyEvent (4)`, `PointerEvent (5)`, `ClientCutText (6)`.
  - Server → Client: `FramebufferUpdate (0)` + `RectHeader (12 byte)`, `SetColourMapEntries (1)`, `Bell (2)`, `ServerCutText (3)`.
- [x] **P1.1.5 — `ProtoHandler` Trait'i ve Handshake State Machine (`RfbState`):** RealVNC'nin `CProtoV3`/`V4Down`/`V4` mantığına benzer şekilde versiyon müzakeresi (3.3 / 3.7 / 3.8 otomatik seçimi + `ProtocolVersion` max sınırı), security type seçimi ve `ReadingVersion → ... → Normal → Closing` durum geçiş makinesini saf (I/O-bağımsız) test edilebilir yapıda tasarla.
- [x] **P1.1.6 — X11 KeySym Eşleme Tablosu (`keysym.rs`):** ASCII, kontrol/fonksiyon/navigasyon tuşları, numpad, modifier'lar (`Shift`, `Ctrl`, `Alt`, `Meta/Super`), `AltGr` ayrımı ve **Türkçe karakterler** (`ğ, ş, ı, İ, ö, ü, ç` → Unicode keysym `0x0100_0000 | cp`) için eksiksiz dönüştürücü yaz.
- [x] **P1.1.7 — `rfb-core` Birim & Property Testleri:** `proptest` ile tüm mesaj ve `PixelFormat` codec'leri için round-trip testleri, sınır değer/bozuk paket negatif testleri ve `SetEncodings` bayt uzunluğu regresyon testi yaz.

#### P1.2 — `rfb-transport`: Ağ ve Akış Katmanı
- [x] **P1.2.1 — Async Stream Soyutlaması (`IoStream`):** `tokio::io::{AsyncRead, AsyncWrite}` tabanlı, sonradan TLS (`tokio-rustls`) veya AES-GCM kayıt katmanı ile sarmalanabilir (wrap edilebilir) `BoxedStream` soyutlamasını oluştur.
- [x] **P1.2.2 — TCP Bağlantı Yönetimi:** IPv4/IPv6 dual-stack bağlantı, `TCP_NODELAY` etkinleştirme (düşük gecikmeli fare/klavye için kritik!), TCP keepalive, bağlantı & okuma/yazma zaman aşımı (`tokio::time::timeout`) desteği ekle.
- [x] **P1.2.3 — Tamponlu Okuma/Yazma ve Büyük Paket Koruması:** `BufReader`/`BufWriter` sarmalayıcıları, kısmi okuma güvenliği ve tek bir mesajda aşırı bellek tahsisini önleyen üst sınır kontrolleri ekle.

#### P1.3 — `rfb-crypto`: Temel Kimlik Doğrulama (MVP)
- [x] **P1.3.1 — `SecurityType` Trait'i:** Asenkron `handshake(&mut self, stream)` ve başarılı oturum sonrası akışı şifreli akışa çeviren `wrap(self, stream)` arayüzünü tanımla.
- [x] **P1.3.2 — `SecTypeNone (1)` ve `SecTypeVncAuth (2)`:** 16-byte challenge üzerinde bit-terslenmiş anahtar ile DES-ECB (`des` + `cipher`) yanıt hesaplama; parolaların bellekten silinmesi için `zeroize::Zeroizing<String>` kullanımı.
- [x] **P1.3.3 — RFB 3.3 / 3.7 / 3.8 `SecurityResult` Yönetimi:** 3.8'de başarısız durumda `reason_length + reason` okuma, 3.3'te `None` için `SecurityResult` gelmemesi kuralını eksiksiz işle.
- [x] **P1.3.4 — VncAuth Test Vektörleri:** RFC 6143 / TigerVNC bilinen challenge-password çiftleriyle birim testi ve `tokio::io::duplex` üzerinde sahte sunucu handshake testi yaz.

#### P1.4 — `rfb-framebuffer`: Piksel Tamponu ve Renk Dönüşümü
- [x] **P1.4.1 — `WritableFramebuffer` Trait'i ve `FullFramePixelBuffer`:** GPU'ya doğrudan yüklenmeye uygun 32-bit BGRA/RGBA bellek tamponu, sınır güvenli `write_rect`, çakışan kaynak/hedef bölgelerini bozmadan kopyalayan `copy_rect` (memmove semantiği!).
- [x] **P1.4.2 — `ColorConverter` ve `ColourMap`:** Sunucudan gelen 8/16/24/32-bit true-color veya 8-bit paletli (`SetColourMapEntries`) pikselleri hedef 32-bit formata dönüştüren hızlı dönüştürücü (`TransPixelBuffer` mantığı).
- [x] **P1.4.3 — `Region` (Kirli Bölge / Damage Takibi):** Güncellenen dikdörtgenleri birleştirip bounding-box veya dikdörtgen listesi olarak tutan `Region` yapısı (hem ekran çizimini hem ağ bant genişliğini optimize eder).

#### P1.5 — `rfb-decode`: MVP Encoding Decoder'ları
- [x] **P1.5.1 — `Decoder` Trait'i ve `Dispatcher`:** Encoding ID'sine göre decoder seçen, bilinmeyen encoding'de protokolü kontrollü kapatan (`CloseReason`) dağıtıcı yapı.
- [x] **P1.5.2 — `RawDecoder (0)`:** Sıfır gereksiz kopya ile doğrudan framebuffer'a satır/blok yazma ve boyut sınır doğrulaması.
- [x] **P1.5.3 — `CopyRectDecoder (1)`:** `src_x, src_y` okuma, kaynak+hedef sınır doğrulaması ve `fb.copy_rect(...)` çağrısı.
- [x] **P1.5.4 — `RREDecoder (2)` ve `HextileDecoder (5)`:** 16×16 tile tabanlı Hextile (`Raw`, `BackgroundSpecified`, `ForegroundSpecified`, `AnySubrects`, `SubrectsColoured`) tam implementasyonu (düşük bant genişliğinde çok etkilidir ve tüm VNC sunucuları destekler).
- [x] **P1.5.5 — Golden-Image Decoder Testleri:** Kaydedilmiş Raw/CopyRect/RRE/Hextile paket fixture'larından üretilen framebuffer'ı beklenen RGBA çıktısıyla karşılaştıran testler yaz.

#### P1.6 — `rfb-client` ve `rfb-app` (MVP Çalışan Uygulama)
- [x] **P1.6.1 — Headless Oturum Motoru (`rfb-client`):** Ağ okuma/yazma döngüsü (`tokio::select!`), ilk full `FramebufferUpdateRequest(incremental=false)` ardından sürekli `incremental=true` döngüsü, girdi kuyruğu ve temiz kapanış (`CancellationToken`).
- [x] **P1.6.2 — MVP Pencere ve Render (`winit` + `wgpu` + `egui`):** Framebuffer'ı `wgpu::Texture` üzerinde gösteren pencere; sadece kirli `Region` değiştikçe texture güncellemesi ve `request_redraw()`.
- [x] **P1.6.3 — MVP Fare & Klavye İletimi:** Pencere içi koordinatları uzak framebuffer koordinatlarına çevirerek `PointerEvent` (sol/orta/sağ tık + scroll wheel bit 3/4 + yatay scroll bit 5/6) ve `KeyEvent` gönderimi.
- [x] **P1.6.4 — CLI Başlatıcı (`clap`):** `rustvnc connect host:5900 --password ... --view-only --shared --encoding hextile` şeklinde doğrudan oturum başlatma.
- [ ] **P1.6.5 — MVP Doğrulama Testi:** Gerçek `TigerVNC` ve `x11vnc` sunucusuna bağlanıp masaüstünü canlı görüntüle, pencere sürükle, Türkçe metin yaz ve temizce bağlantıyı kes. *(Offline `tokio::io::duplex` tam oturum testi geçti; canlı VNC sunucunuzla etkileşimli doğrulama için hazır.)*

---

### P2 — Güvenlik, RealVNC Server Uyumluluğu, Şifreleme ve Config Sistemi (Yüksek Öncelik — Öne Çekildi)

*Amaç: P1 MVP çalışır çalışmaz mevcut **RealVNC Server**, **TigerVNC**, **TightVNC** ve kurumsal sunuculara varsayılan şifreli ayarlarıyla sorunsuz bağlanabilme, TOFU sertifika doğrulama, katmanlı yapılandırma ve güvenli sır saklama altyapısını kurmak.*

#### P2.1 — TLS / VeNCrypt ve Host Kimlik Doğrulama (`rfb-crypto`)
- [x] **P2.1.1 — `VeNCrypt (19)` Tam Desteği:** Versiyon müzakeresi (`0.2`), alt tip seçimi ve `tokio-rustls` ile stream wrapping:
  - `TLSNone (257)`, `TLSVnc (258)`, `TLSPlain (259)` (anonim/DH veya self-signed TLS)
  - `X509None (260)`, `X509Vnc (261)`, `X509Plain (262)` (sertifikalı TLS)
  - `Plain (256)` (yalnızca kullanıcı açıkça onaylarsa uyarıyla)
- [x] **P2.1.2 — `SecVerifier` (Akıllı Uyarı + TOFU Host Parmak İzi Doğrulama):** RealVNC'nin `SecVerifier` / `identity_check` mantığında:
  - En güçlü şifreli yöntemi otomatik müzakere et.
  - İlk bağlantıda sunucu X.509/RSA anahtarının SHA-256 parmak izini + okunabilir kelime özetini gösterip TOFU veritabanına kaydet.
  - **Parmak izi değiştiğinde (`DeviceIdentityChanged`) kırmızı MITM uyarısı** ile bağlantıyı durdur.
  - Şifresiz (`None`/`VncAuth`) sunucuda tek seferlik onay uyarı diyaloğu göster.
- [x] **P2.1.3 — Kullanıcı/Parola ve Apple ARD Desteği:** `UserPasswd`, `Plain` ve macOS Screen Sharing ile uyum için Apple ARD (DH + AES-128-ECB kimlik doğrulama) security type implementasyonu.

#### P2.2 — RealVNC Server / TigerVNC RSA-AES (`RA2` / `RA256`) Uyumluluğu
- [x] **P2.2.1 — Canlı Paket Yakalama & Spec Doğrulama:** Yerel ağdaki `RealVNC Server` test ortamında (`192.0.2.10:5900` → `[VeNCrypt, Ra256, Ra2]`) `RA2 (5)`, `RA2ne (6)`, `RA256 (129)`, `RAne256 (130)` ve `VeNCrypt (19)` tel protokolü doğrulandı ve `docs/RA2_RA256_PROTOCOL.md` altına yazıldı.
- [x] **P2.2.2 — TigerVNC / RealVNC RSA-AES (`RA2` / `RA256`) Uygulaması:** RSA-2048/3072 anahtar değişimi + AES-EAX oturum kayıt katmanı (`AesEaxStream`) + `RA2UserPass=1` / `RA2Pass=2` alt tiplerini saf Rust (`rsa`, `eax`, `aes`, `sha1`, `sha2`) ile `rfb-crypto` içine ekle.
- [x] **P2.2.3 — `EncodingList` ve `SecurityTypes` Müzakere Politikası:** Konfigürasyondan izin verilen güvenlik tiplerini ve minimum şifreleme seviyesini (`AlwaysMaximum / PreferOn / PreferOff / AlwaysOff`) yöneten politika motorunu yaz.

#### P2.3 — Katmanlı Config Registry, Depolama ve Sır Yönetimi (`rfb-config`)
- [x] **P2.3.1 — Priority Tabanlı `ConfigRegistry`:** RealVNC'nin `ConfigParameter: priority N` mantığını birebir uygula: `0=Gömülü Varsayılan < 10=Sistem Politikası < 20=Kullanıcı Ayarı < 30=Bağlantı/.vnc Dosyası < 40=CLI Argümanı < 50=Cloud/Admin Politikası`. Her parametrenin tip doğrulaması ve kaynak izi olsun.
- [x] **P2.3.2 — Kalıcı Depolama (`config.toml` + `sqlite`):** OS standart dizinlerini (`directories` crate: Windows `%LOCALAPPDATA%`/`%APPDATA%`, Linux XDG, macOS Application Support) kullan; uygulama ayarları `config.toml`, adres defteri / son bağlantılar / TOFU parmak izleri / thumbnail önbelleği `sqlite` (`rusqlite`) içinde tutulsun.
- [x] **P2.3.3 — `.vnc` Bağlantı Dosyası Import/Export:** RealVNC/TigerVNC `.vnc` INI-benzeri bağlantı dosyalarını (Host, Port, FriendlyName, Scaling, Quality, Password obfuscation uyarısıyla) okuyup kaydetme.
- [x] **P2.3.4 — OS Keyring Varsayılan + İsteğe Bağlı Master Password Kasası:** Kayıtlı sunucu parolalarını asla düz metin saklama; varsayılan olarak OS Keyring (`keyring` — Windows Credential Manager / macOS Keychain / Linux Secret Service) kullan; isteğe bağlı olarak **Master Password** (Argon2id anahtar türetme + AES-256-GCM kasası + `PasswordMasterTimeout` otomatik kilitleme + "tüm kayıtlı parolaları ve önizlemeleri sil" desteği) seçeneğini ekle.
- [x] **P2.3.5 — İmzalı Config Paketi (`.pkg` Mantığı):** İleride bulut veya kurumsal dağıtım için gömülü public key ile doğrulanan imzalı yapılandırma (`Ed25519` + isteğe bağlı `RSA-PSS-SHA256`) ve `ExpiryTime` önbellek doğrulayıcısını yaz.

#### P2.4 — Ağ Proxy'leri ve Reverse VNC (Listening Viewer)
- [x] **P2.4.1 — Proxy Desteği (`rfb-transport`):** Sistem proxy'si (ortam değişkenleri `HTTPS_PROXY`, `ALL_PROXY`, `HTTP_PROXY`, `NO_PROXY`), manuel HTTP CONNECT tüneli (Basic auth destekli) ve saf Rust SOCKS5 (RFC 1928 / RFC 1929) desteği.
- [x] **P2.4.2 — Listening Viewer (Reverse VNC):** `ListenMode` / `TcpListenAddresses` (varsayılan port `5500`) üzerinden sunucudan gelen ters bağlantıları kabul etme, güvenlik onayı ve UI'da "Dinleniyor" durum göstergesi.
- [x] **P2.4.3 — Yerel Ağ Keşfi (mDNS / Bonjour):** Opsiyonel `mdns-sd` crate'i ile yerel ağdaki `_rfb._tcp.local.` VNC sunucularını otomatik listeleme.

---

### P3 — Performans, Modern Encoding'ler ve Gerçek Kullanım Kalitesi (Yüksek Öncelik)

*Amaç: Şifreli ve uyumlu istemciyi günlük kullanımda akıcı, düşük gecikmeli, bant genişliği dostu ve yüksek verimli bir 60fps VNC deneyimine dönüştürmek.*

#### P3.1 — Yüksek Sıkıştırmalı Encoding'ler (`rfb-decode`, Varsayılan Saf Rust)
- [x] **P3.1.1 — Kalıcı Zlib Akışı ve `ZlibDecoder (6)`:** Oturum boyunca tek `flate2::Decompress` (`zlib-rs` saf Rust backend) bağlamını koruyan akış + decompression-bomb üst limiti.
- [x] **P3.1.2 — `TRLEDecoder (15)` ve `ZRLEDecoder (16)`:** TRLE için 16×16, ZRLE için 64×64 tile, `CPIXEL` (24-bit sıkıştırılmış true-color!) desteği, tüm subencoding tipleri (Raw, Solid, Packed Palette 2/4/16 renk, Plain RLE, Palette RLE) ve sıkı sınır denetimleri.
- [x] **P3.1.3 — `TightDecoder (7)` + `JPEG` Desteği:** 4 bağımsız zlib stream'i, Basic/Fill/JPEG alt modları, Copy/Palette/Gradient filtreleri ve saf Rust JPEG çözme (`zune-jpeg` / `jpeg-decoder`; opsiyonel `--features turbojpeg` hızlandırıcı); `-23..-32` JPEG kalite ve `-247..-256` sıkıştırma seviyesi pseudo-encoding'leri.
- [x] **P3.1.4 — `JpegDecoder (21)` (Standalone JPEG) ve Video Codec Hazırlığı:** `VideoDecoder` trait soyutlaması; ileride opsiyonel `--features h264` (`20` / `50`) eklemeye hazır arayüz.

#### P3.2 — Modern Pseudo-Encoding'ler ve Protokol Akış Kontrolü
- [x] **P3.2.1 — `LastRect (-224)` ve `DesktopName (-307)`:** Değişken dikdörtgen sayısı ve dinamik pencere/sekme başlığı güncellemesi.
- [x] **P3.2.2 — `DesktopSize (-223)` ve `ExtendedDesktopSize (-308)` + `SetDesktopSize (251)`:** Sunucu çözünürlük değiştiğinde framebuffer ve GPU texture'ı sıfır kesintiyle yeniden boyutlandırma; pencere boyutu değiştiğinde sunucudan dinamik çözünürlük talep etme (`entVwr_dynamic_resolution`).
- [x] **P3.2.3 — `Cursor (-239)`, `XCursor (-240)` ve `CursorWithAlpha (-314)`:** Uzak fare imlecini yerel OS/GPU imleci olarak düşük gecikmeyle çizme; hotspot ofseti, şeffaflık kanalı ve "Dot Cursor / No Cursor" seçenekleri.
- [x] **P3.2.4 — `Fence (-312)` ve `ContinuousUpdates (-313)`:** `EnableContinuousUpdates (150)` ile request/response bekleme gecikmesini ortadan kaldırma; `ClientFence`/`ServerFence (156)` ile senkronizasyon, akış kontrolü (backpressure) ve anlık **RTT (ping)** ölçümü.
- [x] **P3.2.5 — `QEMU Extended Key Event (-258)`, `QEMU LED State (-261)` ve `ExtendedMouseButtons (-316)`:** Fiziksel scancode tabanlı klavye iletimi (klavye düzeni uyumsuzluklarını tamamen çözer!), CapsLock/NumLock/ScrollLock senkronizasyonu ve ileri/geri fare tuşları.

#### P3.3 — Adaptif Kalite Seçici ve Performans Hattı
- [x] **P3.3.1 — `QualSelector` (Otomatik Kalite & Bant Genişliği Motoru):** RealVNC'nin `QualSelector.cxx` mantığında; gelen veri hızını (kbit/s) ve Fence RTT'sini hareketli pencereyle ölçerek `Auto / High / Medium / Low / Custom` modlarında encoding önceliğini, `ColorLevel`'ı ve `JpegQuality`'yi dinamik olarak `SetEncodings` ile güncelle.
- [x] **P3.3.2 — Asenkron Decoder İş Parçacığı (Pipeline):** Ağ okuma → kanal → ayrı CPU decoder thread'i → çift tamponlu (double-buffered) veya `Arc<RwLock>` framebuffer → UI GPU kısmi yükleme hattı kur; ağır Tight/ZRLE çözümlemesi ağ okumayı ve UI 60fps akışını asla bloklamasın.
- [x] **P3.3.3 — `PointerEventInterval` (Fare Olayı Birleştirme):** Hareket (`MouseMove`) olaylarını yapılandırılabilir aralıkla (varsayılan ~16 ms) birleştir (coalesce), ancak tuş basma/bırakma ve scroll olaylarını gecikmesiz anında gönder.

#### P3.4 — Pano (Clipboard) ve Sistem Olayları
- [x] **P3.4.1 — Çift Yönlü Pano (`arboard`):** `ClientCutText (6)` ve `ServerCutText (3)` desteği; ISO-8859-1 (RFC 6143) ↔ UTF-8 dönüşümü + RealVNC'nin "pre-4.1 UTF-8 zorla" seçeneği; döngüsel geri besleme (echo loop) engelleme.
- [x] **P3.4.2 — `Extended Clipboard (0xC0A1E5CE)`:** UTF-8 metin, büyük pano verilerinde talep üzerine (on-demand) transfer ve `SendClipboard` / `AcceptClipboard` / `DisableClipboard` izin kontrolleri.
- [x] **P3.4.3 — `Bell (2)` ve Keystroke Enjeksiyonu:** Sunucudan gelen `Bell` mesajında yerel uyarı/görsel bildirim (`AcceptBell`); panodaki metni veya parolayı uzak ekrana klavye tuşu gibi yazma (`SendClipboardKeystrokes` / `SendPasswordKeystrokes` — panonun kapalı olduğu login ekranlarında çok faydalı!).

---

### P4 — Masaüstü UI, Oturum Araç Çubuğu ve Zengin Viewer Özellikleri (Orta Öncelik)

*Amaç: CLI aracından çıkıp RealVNC Connect kalitesinde şık, sezgisel, çoklu oturum/monitör destekli tam bir masaüstü uygulamasına dönüşmek.*

#### P4.1 — UI ↔ Core Ayrımı ve Ana Arayüz (`rfb-app`)
- [x] **P4.1.1 — `rfb-ipc` Komut/Olay Mimarisi:** UI sadece `UiCommand` gönderir ve `CoreEvent` dinler (`SessionConnecting`, `AuthRequired`, `HostVerifyRequired`, `FrameUpdated`, `StatsUpdated`, `SessionClosed(CloseReason)`). Ağ/protokol kodu UI thread'ine asla sızmaz.
- [x] **P4.1.2 — Ana Pencere ve Adres Defteri:** RealVNC Connect ana ekran düzeni:
  - Hızlı doğrudan bağlantı çubuğu (`Direct Connection` — `host:port`, otomatik tamamlama, geçmiş)
  - Cihaz listesi: **Grid** (masaüstü önizleme/thumbnail kartları!) ve **Liste** görünümü
  - Arama, etiket/klasör (Labels), favoriler, son bağlantılar, sıralama ve kapsam (Scope/Team) kenar çubuğu
  - Sağ tık / cihaz ayarları (Özellikler, Kalite, Ölçekleme, Güvenlik, Sil/Unut)
- [x] **P4.1.3 — Kimlik Doğrulama & Bağlantı İlerleme Diyalogları:** Bağlantı aşamaları progress göstergesi, Kullanıcı/Parola ve VNC Parola formu, `SecVerifier` sertifika onay ekranı, yeniden bağlanma (auto-reconnect with backoff) banner'ı.
- [x] **P4.1.4 — Tema, Erişilebilirlik ve Yerelleştirme (`l10n`):** Sistem temasını izleyen Açık/Koyu tema, klavye navigasyonu, Türkçe (`tr_TR`) + İngilizce (`en_US`) yerelleştirme (desteklenmeyen locale'de `en_US` fallback — RealVNC `tr_TR:en_US` davranışı).
- [x] **P4.1.5 — Özel URL Şeması ve `.vnc` Dosya İlişkilendirme:** `rustvnc://host:5900` bağlantıları ve çift tıklanan `.vnc` dosyaları ile uygulamanın mevcut örneğini (single-instance IPC) uyandırıp oturum açma.

#### P4.2 — Oturum Penceresi ve Araç Çubuğu (Session Toolbar)
- [x] **P4.2.1 — Sabitlenebilir / Gizlenebilir Oturum Araç Çubuğu ve Klavye Yakalama (Grab):** Ekranın üstünde fare yaklaşınca açılan ve sabitlenebilen (pin/unpin) modern toolbar:
  - Bağlantıyı Kes (`Disconnect`), Tam Ekran (`Fullscreen` — F8/özel kısayol menüsü)
  - **Klavye Kısayolu Yakalama (`Keyboard Grab`):** Tam ekranda `Alt+Tab`/`Win` tuşlarını otomatik uzak makineye yakala, pencereli modda yerel OS'ta bırak + toolbar/kısayol (`Ctrl+Shift+G`) ile anlık toggle
  - Ölçekleme (`Scale to Fit`, `100%`, `Aspect Fill`, özel yakınlaştırma) + kaydırma çubukları & kenar kaydırma (`bumpScrollSpeed`)
  - Kalite seçici (`Auto`, `High`, `Medium`, `Low`)
  - Özel Tuş Kombinasyonları (`Ctrl+Alt+Del`, `Alt+Tab`, `Win/Super`, `PrtSc`, `Ctrl+Shift+Esc`)
  - Sadece İzle (`View Only`) / Yerel Girdi Kilidi toggle'ı
  - Oturum Bilgisi Paneli (Aktif RFB sürümü, şifreleme/cipher, son encoding, anlık FPS, RTT ms, bant genişliği kbit/s, çözünürlük)
- [x] **P4.2.2 — Hibrit Sekmeli + Ayrı Pencere (Detach) & Per-Monitor HiDPI Yönetimi:** Varsayılan olarak oturumları tek ana pencerede **sekmeler (tabs)** halinde aç; kullanıcının seçtiği sekmeyi tek tıkla bağımsız OS penceresine ayırabilmesini (**detach**) ve geri birleştirebilmesini (**re-attach**), pencere konum/boyut hatırlamayı (`window_state`) ve Per-Monitor DPI farkındalığını uygula.
- [x] **P4.2.3 — Çoklu Monitör Seçimi (`MonitorSelect`):** Uzak bilgisayarda birden fazla ekran varsa tüm ekranlar veya tek monitör (Monitör 1 / 2 / 3) arasında anlık geçiş veya her monitörü ayrı pencerede (`MultiSurface`) açma.

#### P4.3 — Ek Veri Kanalları (Gelişmiş Özellikler)
- [x] **P4.3.1 — Yerel Oturum Ekran Kaydı (`ScreenRecorder`):** İstemci framebuffer karelerini arka plan thread'inde saf Rust RIFF/AVI video dosyası olarak kaydetme; ayarlanabilir FPS, hedef bitrate ve kayıt klasörü açma diyaloğu.
- [x] **P4.3.2 — Dosya Transferi (`File Manager`):** RFB `FileTransfer (7)` uzantısı üzerinden çift panelli (yerel ↔ uzak) dosya gezgini, sürükle-bırak yükleme/indirme, ilerleme çubuğu, duraklat/devam/iptal ve izin kontrolü.
- [x] **P4.3.3 — Oturum İçi Sohbet (`Chat`):** RFB `TextChat (11)` uzantısı ile gerçek zamanlı metin sohbeti, okunmamış sayacı ve otomatik açılma (`AutoLaunchChat`).
- [x] **P4.3.4 — Ses Aktarımı (`Audio`):** `QEMU Audio (-259)` protokolü, PCM format normalleştirme, jitter tamponu, peak seviye göstergesi + sessize alma/ses seviyesi kontrolü.
- [x] **P4.3.5 — Ekran Üstü Çizim (`Annotation`) ve Uzaktan Güç (`xvp`):** Uzak ekran üzerinde kalem/fosforlu/ok/lazer işaretçi çizimi ve `xvp (250)` ile onaylı yeniden başlatma / kapatma / sert sıfırlama komutları.

---

### P5 — [Opsiyonel / Gelecek Faz] Bulut, Relay, Directory ve Code Connect Katmanı (Düşük Öncelik)

*Amaç: Port yönlendirme (port forwarding) gerektirmeden NAT arkasındaki cihazlara güvenle bağlanabilme, merkezi cihaz dizini, online/offline durumu ve 9 haneli tek seferlik destek kodu (Code Connect / On-Demand Assist) yeteneklerini eklemek.*

> [!NOTE]
> RealVNC'nin bulut servisleri (`*.services.vnc.com`) kapalı ve kriptografik olarak kilitlidir. Bu aşamada **aynı mimari tasarım** (imzalı bootstrap, 3'lü failover, auth/dir/presence, relay, Code Connect) kendi self-host edilebilir açık Rust sunucumuzla (`rfb-cloud-server`) kurulur.

- [ ] **P5.1 — Bulut Protokolü ve API Tasarımı (OpenAPI / ADR):** RealVNC §6.2 akışını temel alan temiz REST + WebSocket/QUIC API tasarımı:
  - `/bootstrap/1.0/configuration` (imzalı config + CA + uç nokta listesi)
  - `/auth/1.0/sessions`, `/auth/1.0/tokens/refresh`, `/auth/1.0/oidc/*`, `/auth/1.0/2fa/*`
  - `/directory/1.0/teams`, `/directory/1.0/teams/{id}/devices`, `/directory/1.0/devices/{id}/connect`
  - `/presence/1.0/stream` (WebSocket/SSE ile anlık online/offline)
  - `/code-connect/1.0/codes` (tek seferlik 9 haneli oturum kodu üretme/çözme)
- [ ] **P5.2 — `rfb-cloud-server`: Self-Hosted Relay + Kontrol Düzlemi (`axum` + `sqlx` + `rustls`):**
  - End-to-End şifreli (E2EE) TCP/WebSocket/QUIC **Relay Sunucusu** (relay sunucusu RFB trafiğini çözemez; sadece şifreli akışı eşleştirir!)
  - İsteğe bağlı doğrudan P2P (STUN/ICE hole-punching) → başarısızsa otomatik Relay fallback
  - Kullanıcı, Team/Organizasyon, rol tabanlı erişim (RBAC) ve eşzamanlı oturum limiti (`ConcurrentSessions`, `maxSessions`) yönetimi
- [ ] **P5.3 — `rfb-cloud` İstemci Crate'i:**
  - Gömülü imzalı bootstrap config + `BootstrapCache` + `ExpiryTime` önbellekleme
  - Çoklu uç nokta failover (`a/b/c`) + üstel geri çekilme (`max-backoff-secs`)
  - TLS sertifika/CA pinning (`issuer` + gömülü kökler + On-Premise `opc_ca.pem` desteği)
  - Makineye özgü kalıcı `deviceId` (UUID v4), çoklu Team/Organizasyon bağlamı yönetimi
- [ ] **P5.4 — Kimlik Doğrulama, SSO (OIDC) ve 2FA:** E-posta/parola + TOTP 2FA + kurtarma kodları (backup codes) + OIDC (Entra ID / Keycloak / Google / GitHub) tarayıcı akışı (PKCE + loopback/custom-URI callback).
- [ ] **P5.5 — Code Connect & On-Demand Assist (ODA / Helpdesk):**
  - Yardım isteyen tarafta tek seferlik 9 haneli kod + QR kod üretme
  - Yardım eden tarafta kodu girip relay üzerinden anında bağlanma, son kullanıcı onay diyaloğu ve tek seferlik oturum sonlandırma
- [ ] **P5.6 — Özellik Bayrakları (Feature Flags) ve Politika Yönetimi:** RealVNC'nin `CFeature*` modeline benzer şekilde kurumsal/team politikalarıyla dosya transferi, pano, ekran kaydı veya minimum şifreleme kurallarını uzaktan yönetebilme.

---

### P6 — [Opsiyonel / İkinci Ürün] Sunucu (Inbound / Host) Uygulaması (`rfb-server`) (İleri Aşama)

*Amaç: Sadece bağlanan değil, bağlantı **kabul eden** (RealVNC Server / Inbound eşdeğeri) güvenli, düşük CPU'lu Rust VNC sunucusunu geliştirmek.*

- [x] **P6.1 — RFB Sunucu Çekirdeği (`SConnection` / `SProto`):** RFB 3.3–3.8 sunucu state machine (`crates/rfb-server/src/{server.rs, connection.rs, auth.rs}`), çoklu eşzamanlı istemci yönetimi (`shared_flag`, `max_viewers` limiti), `SecurityType` sunucu tarafı (`VeNCrypt` TLS 1.3 varsayılan, `RA256`/`RA2`, opsiyonel `VncAuth`/`None`).
- [x] **P6.2 — Yüksek Performanslı Ekran Yakalama (Capture):**
  - **Windows:** DXGI Desktop Duplication API (`windows` crate, `crates/rfb-server/src/capture/windows.rs`) ile donanım hızlandırmalı kare + **dirty rect** ve **move rect** (doğrudan RFB `CopyRect`!) okuma; kilit ekranı/desteklenmeyen ortamda otomatik GDI `BitBlt`/`GetDIBits` fallback.
  - **Linux:** Wayland (`xdg-desktop-portal` + `PipeWire`) / X11 (`XShm` + `XDamage`) soyutlama katmanı ve headless fallback (`crates/rfb-server/src/capture/mod.rs`).
  - **macOS:** `ScreenCaptureKit` soyutlama katmanı ve headless fallback.
  - Çoklu monitör envanteri (`EnumDisplayMonitors`) ve `MonitorSelect` / `ExtendedDesktopSize` (`MonitorInfo::to_rfb_screens`) desteği.
- [x] **P6.3 — Girdi Enjeksiyonu (Input Injection):**
  - **Windows:** `SendInput` (`crates/rfb-server/src/input/windows.rs` — fare mutlak sanal masaüstü koordinatı, tekerlek/yatay kaydırma, XT Set 1 scancode, `KeySym → VK` + Türkçe dahil `KEYEVENTF_UNICODE`) ve Secure Attention Sequence (`SendSAS` — `sas.dll` üzerinden `Ctrl+Alt+Del`).
  - **Linux / macOS / Test:** Platform soyutlaması (`InputInjector`) ve deterministik `RecordingInputInjector` (`crates/rfb-server/src/input/mod.rs`).
- [x] **P6.4 — Sunucu Encoder Hattı ve Fark Algılama:** Yakalanan kirli bölgeler için `CopyRect`, `Raw`, `Hextile`, `ZRLE`, `Tight` encoder'ları ve 64x64 `TileDiffer` (`crates/rfb-server/src/encoder.rs`); her istemci için bağımsız `ClientEncoderState`, `ContinuousUpdates` ve `Fence` akış/RTT yankılama.
- [x] **P6.5 — İzinler, Roller ve Bağlantı Onayı:**
  - RealVNC `VncAuthUser` rol modeli: `Admin`, `Standard`, `ViewOnly`, `InputOnly` (`crates/rfb-server/src/rbac.rs`)
  - İstemci bazlı ince izinler: `view_screen`, `keyevents`, `pointerevents`, `clipboard`, `file_transfer`, `chat`, `recording`, `local_input_lock`, `screen_blanking`
  - "Bağlantıya izin ver / reddet" (`AllowConnection`) zaman aşımına duyarlı `ChannelApprover` ve yerel Windows `NativePromptApprover` (`MessageBoxW`)
- [x] **P6.6 — Privacy Mode (Ekran Karartma & Yerel Girdi Kilidi):** `PrivacyController` ve `BlankablePixelBuffer` (`crates/rfb-server/src/privacy.rs`); Windows'ta `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` destekli karartma perdesi ve `Ctrl+Alt+Del` acil çıkışını koruyan, bağlantılar kapanınca otomatik serbest kalan yerel girdi kilidi (`BlockInput`).
- [x] **P6.7 — Windows Service Mode + Session 0 Broker (RealVNC `AbComms` Modeli):**
  - Windows Servisi (`StartServiceCtrlDispatcherW` / `RegisterServiceCtrlHandlerExW` / `SetServiceStatus`, `WTSGetActiveConsoleSessionId`, `OpenInputDesktop` — `crates/rfb-server/src/service.rs`)
  - Session 0 servisi ile aktif kullanıcı oturumu arasında paylaşımlı token ile kimliği doğrulanmış **Named Pipe IPC** (`\\.\pipe\RustVnc.<Session>.Broker`, `crates/rfb-server/src/broker.rs`)
  - User Mode (`rustvnc-server run`), Service Mode (`rustvnc-server service`), Broker Agent (`rustvnc-server broker`) ve `TrayStatusSnapshot` durum modeli
- [x] **P6.8 — Inbound Bulut & Code Connect Entegrasyonu:** `InboundCloudAgent`, `PresenceState`, tek seferlik 9 haneli `CodeConnectRegistry` (`XXX-XXX-XXX`, TTL + single-use) ve röle üzerinden gelen E2EE RFB akışlarını doğrudan `RfbServer::accept_relayed_stream` ile devralma (`crates/rfb-server/src/cloud_inbound.rs`).

---

### P7 — Güvenlik Sertleştirme, Fuzzing, Paketleme ve Yayın (Üretim Hazırlığı)

*Amaç: Uygulamayı son kullanıcı ve kurumsal ortamda güvenle kurulabilir, bakımı kolay ve sızma testlerine dayanıklı hale getirmek.*

- [x] **P7.1 — Sürekli Fuzzing (`cargo-fuzz` / `libFuzzer`):** Ağdan gelen güvenilmez veriyi işleyen tüm ayrıştırıcılar için fuzz hedefleri yaz ve milyonlarca iterasyon çalıştır:
  - RFB handshake & mesaj parser (`rfb-core` — `fuzz/fuzz_targets/fuzz_rfb_core.rs` + `crates/rfb-core/tests/fuzz_corpus.rs`)
  - `Raw`, `RRE`, `Hextile`, `Zlib`, `TRLE`, `ZRLE`, `Tight`, `JPEG` decoder'ları (`rfb-decode` — `fuzz/fuzz_targets/fuzz_rfb_decode.rs` + `crates/rfb-decode/tests/fuzz_corpus.rs`)
  - `.vnc` ve imzalı `.pkg` config parser'ları (`rfb-config` — `fuzz/fuzz_targets/fuzz_rfb_config.rs` + `crates/rfb-config/tests/fuzz_corpus.rs` + `.github/workflows/fuzz.yml`)
- [x] **P7.2 — İşletim Sistemi Süreç Sertleştirme (Process Mitigation):**
  - **Windows:** `SetProcessMitigationPolicy` (DEP, ASLR, `ExtensionPointDisable`, `ImageLoadPolicy`, uyumluysa `DynamicCode`) + GPO/config/env/CLI üzerinden acil opt-out anahtarı (`RestrictedMode`, `RUSTVNC_DISABLE_MITIGATIONS`, `--no-mitigations`).
  - **Linux:** `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS`, `seccomp-bpf` denylist ve isteğe bağlı Landlock dosya sistemi kısıtlaması (`FilesystemSandbox`, varsayılan kapalı) (`crates/rfb-hardening`).
- [x] **P7.3 — Performans Benchmark ve Profilleme (`criterion` + `tracy`/`tokio-console`):**
  - `rfb-framebuffer` (`fb_bench`) ve `rfb-decode` (`decode_bench`) Criterion benchmark'ları yazıldı ve ölçüldü; `ColorConverter` fast-path (`SwapRb32` + `RGB565` LUT) ile 1080p dönüşüm süresi %73–%87 hızlandırıldı (`docs/PERFORMANCE_BENCHMARKS.md`).
- [x] **P7.4 — Kurulum Paketleri ve Platform Manifestleri:**
  - **Windows:** Gömülü `PerMonitorV2` + `asInvoker` manifesti (`crates/rfb-app/build.rs` + `packaging/windows/rustvnc.exe.manifest`) ve WiX v4 MSI tanımı (`packaging/windows/main.wxs` — Başlat menüsü, `.vnc` ve `rustvnc://` kaydı).
  - **Linux:** `cargo-deb` / `cargo-generate-rpm` metadata, `.desktop`, MIME XML, AppStream metainfo, Flatpak manifesti ve `build-appimage.sh` (`packaging/linux/`).
  - **macOS:** Universal Binary (ARM64 + x64) `Info.plist` + `build-dmg.sh` (`packaging/macos/`).
- [x] **P7.5 — Kod İmzalama ve Güvenli Otomatik Güncelleme:** Windows Authenticode / macOS Notarization CI release akışı (`.github/workflows/release.yml`, `docs/RELEASE_AND_SIGNING.md`) + Ed25519 imzalı güncelleme manifesti ve SHA-256 doğrulayıcı (`rfb_config::updater` + `rustvnc verify-update`).
- [x] **P7.6 — Tanılama (Diagnostics) ve Dokümantasyon:** Tek tıkla (GUI kenar çubuğu + `rustvnc diagnostics`) parola/token'lardan arındırılmış saf Rust PKZIP tanılama paketi (`rfb_config::diagnostics`); kullanıcı kılavuzu (`docs/USER_GUIDE.md`), protokol uyumluluk matrisi (`docs/COMPATIBILITY_MATRIX.md`) ve geliştirici dokümantasyonu (`docs/DEVELOPER_GUIDE.md`).

---

## 5. Risk Matrisi ve Azaltma Stratejisi

| Risk | Olasılık | Etki | Azaltma Stratejisi |
|---|---|---|---|
| **Kapalı RealVNC uzantıları (`RA4`, `RFB 5/6`, `JRLE/ZRLE2`) uyumsuzluğu** | Yüksek | Orta | Açık standartları (RFB 3.8, VeNCrypt/TLS, TigerVNC RA256, ZRLE/Tight) birinci sınıf tut; RealVNC Server genellikle 3.8 + standart encoding'lere downgrade destekler. |
| **Kötü niyetli/bozuk sunucudan bellek taşması veya Zlib bombası** | Orta | Kritik | Çekirdek crate'lerde `#![forbid(unsafe_code)]`, sıkı `checked_mul` boyut hesapları, Zlib açma byte kotası ve P7.1 fuzzing. |
| **Windows Türkçe klavye / `AltGr` / dead-key bozuklukları** | Yüksek | Yüksek | P1'de X11 KeySym + Unicode mapping + P3'te `QEMU Extended Key Event (-258)` scancode desteğini ekle ve gerçek Windows TR-Q klavyeyle test et. |
| **4K yüksek yenileme hızında UI takılması / yüksek CPU** | Orta | Yüksek | Decoder'ı ayrı thread'de çalıştır, `Region` bazlı kısmi `wgpu::queue.write_texture` kullan, `ContinuousUpdates` + `Fence` ile backpressure uygula. |
| **Windows Server Session 0 / UAC / Winlogon ekranında kararma** | Yüksek | Yüksek | P6'da baştan Service + Session Broker (Named Pipe IPC) mimarisini tasarla; `SendSAS` iznini ve desktop geçişlerini (`OpenInputDesktop`) test et. |
| **Linux Wayland ekran yakalama/girdi kısıtları** | Yüksek | Orta | X11'e bağımlı olma; `ashpd` (xdg-desktop-portal) + PipeWire + RemoteDesktop portalını baştan soyutlama katmanına dahil et. |

---

## 6. Faz Bazlı "Bitti" Kriterleri (Definition of Done)

- **P0 Bitti:** `cargo build --workspace`, `cargo clippy --all-targets`, `cargo test --workspace` ve `cargo deny check` sıfır C bağımlılığıyla (saf Rust) hatasız geçiyor; offline mock RFB sunucusu yeşil ve yerel test profili hazır.
- **P1 (MVP) Bitti:** `rustvnc connect` ile standart VNC sunucularına `None` ve `VncAuth` üzerinden bağlanılıyor; ekran canlı görüntüleniyor; fare tıkları/scroll ve Türkçe dahil klavye girişleri doğru çalışıyor; `proptest` + codec golden testleri yeşil.
- **P2 Bitti:** VeNCrypt/TLS + **RealVNC Server / TigerVNC `RA2`/`RA256`** + Akıllı Uyarı & TOFU parmak izi doğrulama + `ConfigRegistry` priority sistemi + `.vnc` import/export + OS Keyring & isteğe bağlı Master Password + HTTP/SOCKS5 proxy + Reverse VNC eksiksiz çalışıyor.
- **P3 Bitti:** Saf Rust ZRLE + Tight/JPEG + `ContinuousUpdates`/`Fence` + `DesktopSize` + `CursorWithAlpha` + `QEMU Extended Key Event` + çift yönlü UTF-8 pano aktif; 1080p ekranda akıcı 60fps deneyim ve otomatik kalite adaptasyonu doğrulanmış.
- **P4 Bitti:** Adres defteri (grid/list + önizleme), hibrit sekmeli + detach pencere modeli, tam ekran keyboard grab toggle, sabitlenebilir oturum toolbar'ı, çoklu monitör seçimi, ekran kaydı/dosya transferi/sohbet ve TR/EN yerelleştirme tamamlanmış.
- **P5 [Opsiyonel] Bitti:** NAT arkasındaki iki makine port açmadan kendi self-hosted `rfb-cloud-server` üzerinden E2EE relay ve 9 haneli Code Connect koduyla bağlanabiliyor.
- **P6 [Opsiyonel] Bitti:** `rfb-server` Windows (DXGI + Service Mode + `Ctrl+Alt+Del`) ve Linux üzerinde çalışıyor; hem kendi Rust Viewer'ımız hem de TigerVNC/RealVNC Viewer ile sorunsuz bağlanılabiliyor.
- **P7 Bitti:** Fuzzing crash=0, `cargo audit` temiz, Windows MSI / Linux paketleri üretilmiş, performans hedefleri doğrulanmış ve imzalı ilk kararlı sürüm (`v1.0.0`) hazır.
