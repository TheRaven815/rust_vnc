# RFB RSA-AES (`RA2` / `RA256`) & `VeNCrypt` Protocol Notes (`P2.2.1`)

Bu doküman, `RealVNC Server`, `TigerVNC` ve `WayVNC` ile uyumlu `RA2` (`5`), `RA2ne` (`6`), `RA256` (`129`), `RA2ne256` (`130`) ve `VeNCrypt` (`19`) güvenlik el sıkışmalarının tel (wire) formatını ve canlı doğrulama notlarını belgeler.

## 1. Canlı Gözlem Özeti

Yerel ağdaki test sunucusuna (`192.0.2.10:5900`) P1 MVP ile yapılan el sıkışmada sunucunun reklam ettiği güvenlik tipleri:

```text
Offered Security Types: [VeNCrypt (19), Ra256 (129), Ra2 (5)]
```

Sunucu şifresiz `None (1)` ve `VncAuth (2)` tiplerini kapalı tutarak yalnızca şifreli + kullanıcı adı/parola destekli oturumlara izin vermektedir.

## 2. `RA2` / `RA2ne` / `RA256` / `RA2ne256` Tel Protokolü

| Security Type | ID | Simetrik Şifre | Özet (Hash) | Random / Anahtar Boyutu | Oturum Trafiği Şifreli mi? |
| :--- | :---: | :--- | :--- | :---: | :---: |
| `RA2` | `5` | `AES-128-EAX` | `SHA-1` (ilk 16 bayt) | 16 bayt | Evet |
| `RA2ne` | `6` | `AES-128-EAX` | `SHA-1` (ilk 16 bayt) | 16 bayt | Hayır (kimlik doğrulama sonrası ham TCP) |
| `RA256` | `129` | `AES-256-EAX` | `SHA-256` (32 bayt) | 32 bayt | Evet |
| `RA2ne256` | `130` | `AES-256-EAX` | `SHA-256` (32 bayt) | 32 bayt | Hayır (kimlik doğrulama sonrası ham TCP) |

### El Sıkışma Sırası

1. **Sunucu Açık Anahtarı (`Server -> Client`):**
   - `server_key_bits`: `u32` (BE), `1024..=8192`
   - `n = (server_key_bits + 7) / 8`
   - `server_modulus`: `n` bayt (BE unsigned)
   - `server_exponent`: `n` bayt (BE unsigned, soldan `0x00` ile doldurulmuş)
   - **TOFU Kimlik Doğrulama (`SecVerifier`):** `SHA-256(server_key_bits_be4 || server_modulus || server_exponent)` parmak izi hesaplanır ve kayıtlı parmak iziyle karşılaştırılır; değiştiyse `CloseReason::DeviceIdentityChanged` ile bağlantı reddedilir.

2. **İstemci Açık Anahtarı (`Client -> Server`):**
   - İstemci 2048-bit geçici RSA anahtar çifti üretir ve aynı `u32(bits) || modulus[n] || exponent[n]` biçiminde gönderir.

3. **Rastgele Sayı Değişimi (RSA `PKCS#1 v1.5`):**
   - `Server -> Client`: `u16(BE) len` + `RSA_Encrypt(client_pub, ServerRandom)`
   - `Client -> Server`: `u16(BE) len` + `RSA_Encrypt(server_pub, ClientRandom)`

4. **Oturum Anahtarı Türetimi:**
   - **Client → Server anahtarı (`ClientSessionKey`):** `Hash(ServerRandom || ClientRandom)[0..key_bytes]`
   - **Server → Client anahtarı (`ServerSessionKey`):** `Hash(ClientRandom || ServerRandom)[0..key_bytes]`

5. **`AES-EAX` Kayıt Çerçevesi (`AesEaxStream`):**
   - Her yönün `0`'dan başlayan bağımsız 128-bit **little-endian** sayaç nonce'u vardır (`counter.to_le_bytes()`).
   - Kayıt formatı:
     - `len_be`: `u16` (BE) — şifresiz (plaintext) veri uzunluğu (`0..=65535`)
     - `ciphertext`: `len` bayt
     - `tag`: `16` bayt (EAX doğrulama etiketi)
   - **AAD (Associated Data):** 2 baytlık `len_be` başlığıdır.

6. **Karşılıklı Açık Anahtar Özeti (AES-EAX üzerinden):**
   - `Server -> Client`: `Hash(ServerPubWire || ClientPubWire)`
   - `Client -> Server`: `Hash(ClientPubWire || ServerPubWire)`
   - Sabit zamanlı (`subtle::ConstantTimeEq`) karşılaştırma yapılır.

7. **Kimlik Alt Tipi ve Bilgiler (AES-EAX üzerinden):**
   - `Server -> Client`: `u8 subtype`
     - `1` (`RA2UserPass`): Kullanıcı adı + parola beklenir.
     - `2` (`RA2Pass`): Yalnızca parola beklenir (`username_len = 0`).
   - `Client -> Server`:
     - `u8 username_len` + `username` (UTF-8, max 255 bayt)
     - `u8 password_len` + `password` (UTF-8, max 255 bayt)

8. **`SecurityResult` ve Oturum Akışı:**
   - `RA2 (5)` / `RA256 (129)`: `AES-EAX` tüneli açık kalarak `SecurityResult`, `ClientInit`, `ServerInit` ve tüm RFB mesajları şifreli taşınır.
   - `RA2ne (6)` / `RA2ne256 (130)`: Kimlik gönderimi sonrası şifresiz akışa dönülür.

## 3. `VeNCrypt (19)` Versiyon `0.2` Tel Protokolü

1. `Server -> Client`: `major: u8` (`0`), `minor: u8` (`2`)
2. `Client -> Server`: `0x00, 0x02`
3. `Server -> Client`: `ack: u8` (`0` = onay, sıfır dışı = red)
4. `Server -> Client`: `count: u8` + `count × u32(BE)` alt tipler:
   - `256` (`Plain`), `257` (`TLSNone`), `258` (`TLSVnc`), `259` (`TLSPlain`),
     `260` (`X509None`), `261` (`X509Vnc`), `262` (`X509Plain`)
   - TigerVNC şifresiz `1` (`None`) ve `2` (`VncAuth`) türlerini de bu listede sunar.
   - `257..=259` sertifikasız (anonim) TLS kullanır. `rustls` bunu desteklemediği için istemci bu türleri seçmez.
5. `Client -> Server`: seçilen `u32(BE)` alt tip.
6. TLS/X.509 alt tiplerinde (`257..=262`):
   - `Server -> Client`: `ack: u8` (**`1`** = TLS el sıkışmasına hazır, `0` = hata)
   - Ardından `tokio-rustls` ile TLS el sıkışması yapılır; sunucu X.509 sertifikasının DER baytları üzerinden `SHA-256` TOFU parmak izi `SecVerifier` ile doğrulanır.
7. İç kimlik doğrulama:
   - `*None`: ek değişim yok
   - `*Vnc`: klasik 16-bayt `VncAuth` DES-ECB
   - `*Plain`: `u32(BE) user_len` + `u32(BE) pass_len` + `user_bytes` + `pass_bytes` (RFC / VeNCrypt Plain biçimi: her iki uzunluk önce, sonra iki gövde)
8. `SecurityResult` şifreli tünel içinden okunur.
