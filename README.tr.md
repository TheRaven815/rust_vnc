<div align="center">

<img src="packaging/assets/rustvnc.png" alt="RustVNC Logosu" width="96" height="96" />

# RustVNC

**Rust ile yazılmış tek bir masaüstü uygulamasında VNC istemcisi ve sunucusu**

[![English](https://img.shields.io/badge/Language-English-2F6FED?style=for-the-badge)](README.md)
[![Türkçe](https://img.shields.io/badge/Dil-T%C3%BCrk%C3%A7e-E0823D?style=for-the-badge)](README.tr.md)

<br />

[![CI](https://github.com/TheRaven815/rust_vnc/actions/workflows/ci.yml/badge.svg)](https://github.com/TheRaven815/rust_vnc/actions/workflows/ci.yml)
[![Rust 1.95+](https://img.shields.io/badge/Rust-1.95%2B%20(Edition%202024)-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Lisans: MIT OR Apache-2.0](https://img.shields.io/badge/Lisans-MIT%20OR%20Apache--2.0-10B981.svg)](LICENSE-MIT)
[![Güvenli Bellek](https://img.shields.io/badge/Core-forbid(unsafe__code)-0EA5E9)](Cargo.toml)
[![İndir](https://img.shields.io/badge/%C4%B0ndir-Windows%20%7C%20Linux-475569)](https://github.com/TheRaven815/rust_vnc/releases/latest)

<br />

<img src="docs/assets/hero-banner.jpg" alt="RustVNC Uzak Masaüstü Görseli" width="960" />

</div>

---

## Genel Bakış

**RustVNC** ile aynı uygulamadan (`rustvnc`) uzak bilgisayarlara bağlanabilir ve kendi ekranınızı paylaşabilirsiniz. Birden fazla oturumu sekmelerde veya ayrı pencerelerde yönetebilirsiniz. Sunucuyu masaüstü uygulamasından bağımsız çalıştırmak isterseniz `rustvnc-server` dosyasını kullanabilirsiniz.

## İndirme

Tek dosyalık Windows EXE’si dahil tüm [Windows ve Linux x64 paketleri](https://github.com/TheRaven815/rust_vnc/releases/latest) **hem istemciyi hem de sunucuyu** içerir.

| Paket | Nasıl çalıştırılır? | Bağımsız `rustvnc-server` |
| :--- | :--- | :---: |
| Windows `.exe` | İndirdiğiniz dosyayı doğrudan çalıştırın. | Yok |
| Windows taşınabilir `.zip` | Arşivi açıp `rustvnc.exe` dosyasını çalıştırın. | Var |
| Windows `.msi` | Kurulumu tamamlayıp Başlat menüsünden **RustVNC Viewer**’ı açın. | Var |
| Linux `.tar.gz` | Arşivi açıp çıkan klasörde `./rustvnc` komutunu çalıştırın. | Var |

Linux’ta her iki çalıştırılabilir dosya da X11 dâhil tüm oturumlarda `libpipewire-0.3.so.0` kitaplığını kullanır. Bu dosyanın bulunamadığına dair hata alırsanız dağıtımınızın PipeWire çalışma zamanı paketini kurun.

**Bağlanmak için** **Bağlantılar** sekmesini açıp uzak bilgisayarın adresini girin. Örnek: `192.168.1.20:5900`.

**Ekranınızı paylaşmak için** **Bu cihaz** sekmesinde **Erişim Parolası** belirleyin, bağlantı onayını açık bırakın ve **Sunucuyu başlat**’a tıklayın. Varsayılan `0.0.0.0:5900` adresi tüm IPv4 ağ arayüzlerini dinler. Bağlanacak kişiye `0.0.0.0` yerine bilgisayarınızın yerel ağdaki IP adresini verin.

> Parolayı boş bırakırsanız sunucu parolasız bağlantıya izin verir ve şifrelenmemiş `None` seçeneğini de sunar. Her bağlantıda onay isteme ayarı bundan bağımsızdır.

---

## Öne Çıkan Özellikler

### Masaüstü İstemcisi (`rustvnc`)
- **Modern Çoklu Oturum Arayüzü:** Favoriler, etiketler, arama, yerel ağda mDNS/Bonjour keşfi ve isteğe bağlı sunucu duyurusu (`_rfb._tcp.local.`), SQLite önbellekli masaüstü önizlemeleri, hibrit sekme çubuğu + ayrılabilir OS pencereleri (`MultiSurface`), tam **Türkçe / İngilizce** dil desteği ve koyu/açık tema.
- **Piksel kodlamaları:** `Tight` + JPEG, `ZRLE`, `TRLE`, `Zlib`, `ZlibHex`, `Hextile`, `CoRRE`, `RRE`, `CopyRect` ve `Raw`. Windows'ta ayrıca ekran kartının çözdüğü `Open H.264`.
- **Düşük Gecikmeli Kare Akışı:** Adanmış CPU decode iş parçacığı, `Fence` RTT ölçümü, `ContinuousUpdates`, `ExtendedDesktopSize`, `ClientRedirect (-311)` yönlendirme onayı ve hızlı `BGRA`/`RGBA`/`RGB565` piksel dönüşümü.
- **Zengin Üretkenlik Araçları:**
  - **Pano Senkronizasyonu:** Çift yönlü `ExtendedClipboard` + yankı engellemeli klasik Latin-1/UTF-8 pano aktarımı.
  - **Canlı Ses Çıkışı:** QEMU Audio (`-259`), kilit-güvenli halka tampon, doğrusal yeniden örnekleyici ve canlı hoparlör çıkışı: Windows ve macOS'ta `cpal`, Linux'ta `pw-cat`, `paplay` veya `aplay`.
  - **Ekran Kaydı:** Uyarlanabilir bitrate kalite kontrollü **MJPEG** ve **Raw BGR24** RIFF/AVI video kaydedici.
  - **İş Birliği ve Araçlar:** İki yönde dosya ve klasör aktaran Dosya Yöneticisi, canlı Sohbet paneli, ekran üzeri Çizim/İşaretleme, XVP güç kontrolü, Windows ve Linux'ta sistem tepsisi ve tek örnekli `rustvnc://` URI / `.vnc` dosya açma.
- **Esnek Ağ ve Proxy Desteği:** Doğrudan TCP, HTTP `CONNECT`, SOCKS5, **Windows WinHTTP** otomatik sistem proxy çözümlemesi (WPAD/PAC ve IE ayarları) ve iki yönüyle Reverse VNC: istemci bekler (`rustvnc listen`), sunucu ona bağlanır.

### VNC sunucusu (yerleşik veya bağımsız)
- **Windows:** Ekran yakalamak için DXGI Desktop Duplication, bu yöntem kullanılamazsa GDI devreye girer. Klavye ve fare denetimi için `SendInput` kullanılır. Sunucu birincil monitörü, başka bir monitörü veya bütün monitörleri birlikte paylaşır.
- **Linux / Wayland:** Masaüstünün `ScreenCast` portalı ve PipeWire üzerinden tek bir monitör paylaşılır. `RemoteDesktop` izniyle bağlanan kullanıcılar klavyeyi kullanabilir, imleci hareket ettirebilir, tıklayabilir, sürükleyebilir ve kaydırabilir.
- **Linux / X11:** Ekran yakalama ve girdi doğrudan X sunucusu üzerinden çalışır (`XShm`/`GetImage` ve `XTest`). Başka bir program gerekmez. Ekranın tamamı veya tek bir monitör paylaşılır.
- **macOS:** Ekran yakalama için `screencapture` kullanılır. Mevcut sürüm süreci macOS paketi yayımlamıyor.
- **Kimlik doğrulama:** `VeNCrypt` (TLS 1.3), tanımlanan kimlik bilgilerine göre `X509Plain`, `X509Vnc` veya `X509None` sunar. `--username` verildiğinde varsayılan olarak yalnızca hesap girişi (`X509Plain` ve kullanıcı adlı `RA256`) açılır; `X509Vnc` için `--allow-x509-vnc`, şifrelenmemiş eski `VncAuth` için `--allow-vnc-auth` açıkça verilmelidir (ikisi de kullanıcı adı olmadan `RA2`/`RA256` girişini açmaz). Yalnızca parolalı kurulumlarda `X509Vnc` ve `RA256` açık kalır; parola 8 bayttan uzunsa DES tabanlı `X509Vnc`/`VncAuth` yalnızca ilk 8 baytı kullandığı için açılışta uyarı verilir.
- **Bağlantı ve Deneme Koruması:** Sunucu, kimlik doğrulama öncesi el sıkışma zaman aşımı (sürüm değişimi için 10 sn, doğrulama bitene kadar toplam 120 sn; yerel onay penceresi hariç), toplam ve IP / IPv6 `/64` başına bekleyen bağlantı sınırı ile art arda 5 hatalı girişten sonra katlanarak artan geçici engelleme uygular.
- **Erişim Kontrolü ve Gizlilik Modu:** Rol Tabanlı Erişim Kontrolü (`Admin`, `Standard`, `ViewOnly`, `InputOnly`), etkileşimli `AllowConnection` bağlantı onay penceresi ve **özel JPEG perde görseli** destekli, yalnızca Windows'ta çalışan Gizlilik Modu (`WDA_EXCLUDEFROMCAPTURE`).
- **Boşta Kapatma ve Geçmiş:** Seçtiğiniz süre boyunca işlem yapmayan izleyicilerin bağlantısı kapatılabilir. Uygulama, iki yöndeki biten bağlantıların geçmişini yalnızca bu bilgisayarda tutar; geçmişi silebilir veya kapatabilirsiniz.
- **Kayıtlı Parola:** Sunucu parolası yalnızca siz isterseniz ve yalnızca Argon2id özeti olarak saklanır. `VncAuth` ve `X509Vnc` parolanın kendisine ihtiyaç duyduğu için özetle birlikte kullanılamaz.
- **Pano:** Bir izleyici bağlıyken sunucu bilgisayarda kopyalanan metin izleyicilere iletilir, onların gönderdiği metin de sunucu bilgisayarın panosuna yazılır. Bunun için izleyicinin rolünün panoya izin vermesi gerekir.
- **Donanımla H.264 (Windows):** Ekranın video gösteren bölümü, destekleyen izleyicilere H.264 olarak gönderilir; sıkıştırmayı ekran kartı yapar. Görüntü durunca o bölüm keskin haliyle yeniden gönderilir. Uygun donanım yoksa ve Linux'ta öbür kodlamalar kullanılır.
- **Paylaşılan Dosyalar:** Rolü izin veren izleyiciler dosya aktarabilir. Onları tek bir klasörle sınırlayabilir veya dosya aktarımını kapatabilirsiniz (`--files`).
- **Bağımsız kullanım:** `rustvnc-server run` sunucuyu kullanıcı modunda başlatır. Parola verilmezse ve `--allow-none` seçilmezse sunucu başlamaz. Windows hizmeti parolasını `--password-file` ile verilen dosyadan okur; kurulum komutlarını `rustvnc-server info` gösterir. Windows hizmeti **deneyseldir**: Hizmet, kullanıcının masaüstü oturumunun dışında çalıştığı için o masaüstünü henüz paylaşamaz. Bunun yerine `rustvnc-server run` komutunu veya yerleşik sunucuyu kullanın. MSI kurulumu hizmeti kurmaz ve başlatmaz.

#### Wayland masaüstünü paylaşma

Sunucuyu açık masaüstü oturumundan başlatın ve sistemin açtığı pencerede bir monitör seçin. Bunun için PipeWire, `xdg-desktop-portal` ve masaüstünüzle uyumlu bir portal sağlayıcısı gerekir. Yalnızca `ScreenCast` kullanılabiliyorsa sunucuyu başlatmadan önce **Sadece İzle** rolünü seçin (komut satırında `--role viewonly`). Bu modda klavye veya fare izni istenmez.

Sunucu, paylaşımı onaylayıp ilk görüntü karesi alındıktan sonra bağlantı kabul eder. İzni reddederseniz sunucu başlamaz. Masaüstünden paylaşımı sonlandırdığınızda sunucu durur ve bağlantılar kesilir. Yeniden başlatmak için yeni bir paylaşım oturumu gerekir.

---

## Güvenlik ve Sertleştirme

<div align="center">
  <img src="docs/assets/security-stack.svg" alt="RustVNC Çok Katmanlı Güvenlik Mimarisi" width="960" />
</div>

- **Kimlik denetimi:** İstemci, RSA/X.509 kimlikleri için SHA-256 parmak izini ve altı kelimelik bir özeti gösterir. Kayıtlı kimlik değişirse veya bilinen bir sunucu X.509 ile RSA kimlik türü arasında geçiş yaparsa güçlü bir uyarı çıkar. Daha önce şifreli bağlanılan bir sunucu şifresiz bağlantıya düşerse kalıcı olarak hatırlanamayan ayrı bir düşürme uyarısı gösterilir. Kayıtlı kimlikleri ve şifresiz bağlantı onaylarını **Ayarlar -> Bilinen sunucular** bölümünden yönetebilir veya kaldırabilirsiniz.
- **Sunucu kimliği:** Yerleşik ve bağımsız sunucu, sertifikasını ve RSA anahtarını bir kez üretir ve uygulamanın veri klasöründeki `server-identity.pem` dosyasında saklar (Windows hizmetinde parola dosyasının yanında). Bu dosyayı kimseyle paylaşmayın. Silerseniz yeni bir kimlik üretilir.
- **Kayıtlı parolalar ve yönlendirmeler:** Kayıtlı parolalar varsayılan olarak işletim sisteminin anahtarlığında saklanır ve aynı sunucudaki farklı kullanıcıların birbirini ezmemesi için sunucu adresi, port ve kullanıcı adına göre ayrı tutulur. **Ayarlar -> Parolalar** bölümünden isteğe bağlı olarak yerel şifreli Ana Parola Kasası'na (`Argon2id` + `AES-256-GCM`; boşta otomatik kilitleme, ana parola değiştirme, kasa silme ve doğrulanmış depo aktarımı) geçebilirsiniz. Komut satırı komutları (`rustvnc connect`, `rustvnc listen`, `rustvnc-server run`), parolaların süreç listesinde görünmemesi için ortam değişkenlerinin yanında `--password-stdin` seçeneğini de destekler (`-p` uyumluluk için uyarı vererek çalışır); bellekteki parolalar en iyi çaba ilkesiyle temizlenir. Sunucu yönlendirmeleri (`ClientRedirect`) mevcut oturumun parolasını yeni sunucuya aktarmaz ve gerekirse parolayı yeniden sorar.
- **Süreç koruması:** `rfb-hardening`, açılışta platforma özgü korumaları etkinleştirmeyi dener. Grafik arayüzü, GPU sürücülerinin dinamik kod çalıştırmasına izin verir. Linux'taki dosya erişimi kısıtlaması (Landlock) varsayılan olarak kapalıdır; ayrıntılar [kullanım kılavuzunda](docs/USER_GUIDE.md).
- **İndirilen dosyalar:** Paketin SHA-256 değerini aynı sürümdeki `SHA256SUMS.txt` ile karşılaştırabilirsiniz. Uygulama içi güncelleme bunu otomatik yapar ve özeti eşleşmeyen paketi kurmaz. Yayımlanan `update-manifest.json` imzasızdır. Ayrı bir komut olan `verify-update` ise Ed25519 imzalı bir bildirim dosyası gerektirir. `v0.1.4` sonrasındaki sürümlerin dosyalarında imzalı GitHub kaydı da bulunur: `gh attestation verify <dosya> --repo TheRaven815/rust_vnc` komutu, dosyanın bu depoda derlendiğini doğrular.

---

## Sunucu Uyumluluk Matrisi

| Sunucu | RFB Sürümü | Desteklenen Güvenlik Tipleri | Piksel Kodekleri |
| :--- | :---: | :--- | :--- |
| **RealVNC Server** | `3.8` *(5.x/6.x'ten sorunsuz düşürme)* | `RA256`, `RA2`, `VeNCrypt` | `Tight`, `ZRLE`, `TRLE`, `Hextile`, `CopyRect`, `Raw` |
| **WayVNC** *(wlroots / Raspberry Pi)* | `3.8` | `VeNCrypt` TLS, `RA256`, `VncAuth`, `None` | `Tight` + JPEG, `ZRLE`, `Hextile`, `Raw` |
| **TigerVNC** *(`Xvnc` / `x0vncserver`)* | `3.8` | `VeNCrypt` (`X509*`; `TLS*` değil), `RA2`/`RA256`, `VncAuth` | `Tight`, `ZRLE`, `Hextile`, `CopyRect`, `Raw` |
| **TightVNC** | `3.8` | `VncAuth`, `None` | `Tight` + JPEG, `Hextile`, `CopyRect`, `RRE`, `Raw` |
| **x11vnc** | `3.8` | `VeNCrypt`, `VncAuth`, `None` | `Tight`, `ZRLE`, `Zlib`, `Hextile`, `CopyRect`, `Raw` |
| **QEMU VNC** | `3.8` | X.509 ile `VeNCrypt`, `VncAuth`, `None` | `Tight`, `ZRLE`, `Hextile`, `Raw` + QEMU Ses/Tuş/LED |
| **Apple Screen Sharing** | `3.8` | `ARD / DH (30)`, `VncAuth` | `ZRLE`, `Zlib`, `Hextile`, `Raw` |

> Ayrıntılar için [uyumluluk tablosuna](docs/COMPATIBILITY_MATRIX.md) ve [RA2/RA256 protokol notlarına](docs/RA2_RA256_PROTOCOL.md) bakın.

---

## Mimari

<div align="center">
  <img src="docs/assets/architecture.svg" alt="RustVNC modüler mimari" width="960" />
</div>

<details>
<summary><strong>Çalışma alanındaki 12 Rust paketini incele</strong></summary>

| Crate | Unsafe Politikası | Sorumluluk Alanı |
| :--- | :---: | :--- |
| `rfb-core` | `forbid` | RFB 3.3–3.8 protokol tipleri, güvenlik/encoding kimlikleri, `PixelFormat`, hata modeli |
| `rfb-transport` | `forbid` | Asenkron TCP, HTTP `CONNECT` & SOCKS5 proxy, Reverse VNC dinleyici, mDNS keşfi ve duyurusu |
| `rfb-crypto` | `forbid` | `VeNCrypt` TLS/X.509 (`rustls`), `RA2`/`RA256` (RSA + AES-EAX), Apple `ARD`, `VncAuth`, `SecVerifier` |
| `rfb-decode` | `forbid` | Piksel çözücüleri (`Tight`/JPEG, `ZRLE`, `TRLE`, `Zlib`, `ZlibHex`, `Hextile`, `CoRRE`, `RRE`, sistemin çözücüsüyle `Open H.264`) ve veri çerçevelerinin okunması |
| `rfb-framebuffer` | `forbid` | Kirli bölge destekli RGBA tamponu, hızlı piksel dönüşümü, güvenli `CopyRect` |
| `rfb-config` | `forbid` | Öncelikli ayar kayıt defteri, SQLite deposu, `.vnc` ayrıştırıcı, OS Keyring, Argon2id kasası, Ed25519 güncelleyici |
| `rfb-ipc` | `forbid` | Tek örnekli yerel IPC, `rustvnc://` URI ayrıştırıcı, halka tamponlu yapısal loglama ve boyuta göre dönen günlük dosyaları |
| `rfb-client` | `forbid` | Asenkron oturum durum makinesi, akış kontrolü (`Fence`, `ContinuousUpdates`), imleç ve pano yöneticileri |
| `rfb-app` | `forbid` | Masaüstü arayüz (`winit` + `wgpu` + `egui`), CLI, canlı ses, MJPEG kaydedici, sistem tepsisi, sunucu paneli |
| `rfb-hardening` | `deny` *(izole FFI)* | Windows Süreç Sertleştirmesi, Linux Landlock/seccomp-bpf, Windows WinHTTP proxy çözümleyici |
| `rfb-platform` | `deny` *(izole FFI)* | Klavye kısayollarını yakalama (Windows, Wayland, X11), bağlantı ve `.vnc` dosyası ilişkilendirme, Windows arayüz programının terminal çıktısı ve Media Foundation ile H.264 |
| `rfb-server` | `deny` *(izole FFI)* | Yerleşik VNC sunucusu (`rustvnc-server`), ekran yakalama ve girdi enjeksiyonu, RBAC, Gizlilik Modu, deneysel Win32 Servisi |

</details>

---

## Hızlı Başlangıç

### Derleme gereksinimleri
- **Rust `1.95+`** (Edition 2024) — [rustup.rs](https://rustup.rs/) üzerinden kurabilirsiniz.
- Platformunuza uygun bir derleyici ve bağlayıcı gerekir. Ubuntu’da [sürüm paketleri oluşturulurken](.github/workflows/release.yml) kullanılan geliştirme paketlerini şu komutlarla kurabilirsiniz:

```bash
sudo apt-get update
sudo apt-get install build-essential pkg-config libdbus-1-dev libxkbcommon-dev libwayland-dev libx11-dev libxcb1-dev libclang-dev libpipewire-0.3-dev
```

### Masaüstü uygulamasını derleme ve çalıştırma (`rustvnc`)

Örnekleri ayrı ayrı çalıştırın. `192.0.2.10` yerine uzak bilgisayarın adresini yazın.

```bash
# Depoyu klonlayın
git clone https://github.com/TheRaven815/rust_vnc.git
cd rust_vnc

# İstemciyi ve yerleşik sunucu panelini içeren uygulamayı açın
cargo run --release -p rfb-app

# Bir VNC sunucusuna doğrudan bağlanın
cargo run --release -p rfb-app -- connect 192.0.2.10:5900 --encryption always-maximum

# Bir rustvnc:// adresini veya .vnc profilini açın
cargo run --release -p rfb-app -- open "rustvnc://192.0.2.10:5900?encryption=PreferOn"
cargo run --release -p rfb-app -- open "example.vnc"

# Gelen Reverse VNC sunucu bağlantısı için dinlemeye geçin
cargo run --release -p rfb-app -- listen --bind 0.0.0.0:5500

# Yerel ağdaki VNC sunucularını mDNS / Bonjour ile keşfedin
cargo run --release -p rfb-app -- discover --timeout-secs 3

# Hassas bilgileri maskelenmiş bir tanılama ZIP dosyası oluşturun
cargo run --release -p rfb-app -- diagnostics
```

### Bağımsız VNC Sunucusunu Çalıştırma (`rustvnc-server`)

Yerel bir deneme için aşağıdaki örneği Bash’te çalıştırın. Parola yazarken ekranda görünmez. Sunucu yalnızca `127.0.0.1:5900` adresini dinler.

```bash
(
  read -rsp 'Sunucu parolası: ' RUSTVNC_SERVER_PASSWORD || exit 1
  echo
  [[ -n "$RUSTVNC_SERVER_PASSWORD" ]] || exit 1
  export RUSTVNC_SERVER_PASSWORD
  cargo run --release -p rfb-server -- run --bind 127.0.0.1:5900 --username admin
)
```

Windows veya Linux’ta her bağlantıyı elle onaylamak için uygulamadaki **Bu cihaz** sekmesini kullanın. Bağımsız sunucunun `--require-approval` seçeneği Windows’ta onay penceresi açar, diğer platformlarda ise tüm istekleri reddeder.

### Kalite Kontrolleri ve Testler

Son komut için `cargo-deny` kurulu olmalıdır.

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
| [RA2 / RA256 Protokolü](docs/RA2_RA256_PROTOCOL.md) | RSA-AES (`RA2`/`RA256`) ve `VeNCrypt 0.2` bağlantı görüşmesine ilişkin teknik notlar |
| [Geliştirici Kılavuzu](docs/DEVELOPER_GUIDE.md) | Workspace kuralları, fuzzing (`cargo-fuzz`) ve canlı sunucu testleri |
| [Performans Ölçümleri](docs/PERFORMANCE_BENCHMARKS.md) | Criterion benchmark paketleri ve decoder performans profili |
| [Paketleme ve İmzalama](docs/RELEASE_AND_SIGNING.md) | MSI / `.deb` / `.rpm` / AppImage / Flatpak / `.dmg` paketleme ve Ed25519 güncellemeleri |
| [Arayüz Tasarımı](docs/DESIGN.md) | Masaüstü arayüzünün görünüşü ve davranışı (İngilizce) |
| [Uygulama Planı](docs/RUST_VNC_PLAN.md) | Mimari kararlar ve faz kontrol listesi |

---

## Katkıda Bulunma ve Lisans

Katkılarınız, hata bildirimleriniz ve pull request'leriniz her zaman memnuniyetle karşılanır. Değişiklik göndermeden önce `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings` ve `cargo test --workspace` kontrollerinin geçtiğinden emin olun.

Proje, tercihinize göre aşağıdaki lisanslardan biri altında çift lisanslıdır:
- **MIT Lisansı** ([LICENSE-MIT](LICENSE-MIT))
- **Apache Lisansı, Sürüm 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
