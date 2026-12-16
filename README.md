# Kriptoloji: Güvenli Haberleşme Projesi (Sunucu – İstemci | Protokol V2)

**Karadeniz Teknik Üniversitesi — Of Teknoloji Fakültesi, Yazılım Mühendisliği Bölümü**  
**Ders:** Bilgi Güvenliği ve Kriptoloji  
**Ders Yürütücüsü:** Dr. Hakan Aydın  
**Depo:** https://github.com/fatihmcelik/Kriptoloji-Odevi

Bu proje; iki veya daha fazla istemcinin birbirine doğrudan bağlanmadan merkezi bir sunucu üzerinden **Güvensiz Mod** ve **Güvenli Mod (Protokol V2)** seçenekleriyle metin mesajı ve parçalı PDF dosyası paylaşmasını sağlayan, Java TCP soket tabanlı bir masaüstü haberleşme sistemidir.

---

## 1. Proje Özellikleri ve Güvenlik Mimarisi

- **Merkezi Yıldız (Star) Topoloji:** İstemciler birbirinin IP adresini bilmez ve doğrudan bağlanmaz. Her mesaj ve PDF dosyası önce sunucuya gider; sunucu güvenli modda veriyi gönderenin anahtarıyla doğrulayıp çözer, dosyaysa kaydeder ve alıcı istemciye o istemcinin kendi oturum anahtarıyla yeniden şifreleyerek iletir.
- **İki Çalışma Modu:**
  - **Güvensiz Mod:** Metin ve PDF verileri şifrelenmeden açık metin olarak iletilir; Wireshark analizinde içerik doğrudan okunur.
  - **Güvenli Mod (Protokol V2):** Kimlik doğrulamalı el sıkışma, yön bazlı anahtar ayrımı, kütüphanesiz AES-128 şifreleme ve bütünlük/tekrar saldırısı koruması ile çalışır.
- **4 Anahtar Dağıtım Yöntemi:**
  - `RSA-2048` (`RSA/ECB/OAEPWithSHA-256AndMGF1Padding`)
  - `Diffie-Hellman (2048-bit)` (Ephemeral)
  - `ECC (ECDH - secp256r1)` (Ephemeral)
  - `Kyber (ML-KEM-768)` (NIST FIPS 203 kuantum sonrası anahtar kapsülleme)
- **Kuantum Sonrası Sunucu Kimlik Doğrulaması (MITM Koruması):** Sunucu, el sıkışma başında ürettiği açık anahtarı `Dilithium3` (NIST FIPS 204) ile imzalar; istemci, uygulama içinde sabitlenmiş (pinned) sunucu açık anahtarı (`src/main/resources/server_dilithium.pub`) ile imzayı doğrulamadan oturum başlatmaz.
- **Kütüphanesiz Manuel AES-128 Motoru (`ManualAesEngine`):** `GF(2^8)` sonlu alan aritmetiği, S-Box/InvS-Box, KeyExpansion, SubBytes, ShiftRows, MixColumns, AddRoundKey, CBC çalışma modu ve PKCS#7 dolgu standartları hiçbir kriptografi kütüphanesi kullanılmadan sıfırdan kodlanmış; NIST FIPS-197, NIST SP 800-38A ve Java standart JCA (`StandardAesEngine`) ile byte-byte doğrulanmıştır.
- **Protokol V2 Bütünlük, Replay ve Yansıtma Koruması:**
  - **HKDF-SHA256 (RFC 5869):** El sıkışmadan elde edilen ortak sırdan 4 bağımsız yön bazlı anahtar (`c2sEnc`, `c2sMac`, `s2cEnc`, `s2cMac`) türetilir.
  - **Encrypt-then-MAC (`HMAC-SHA256`):** Önce paket başına rastgele 16 byte IV ile AES-128-CBC şifrelemesi yapılır, ardından `[packetType || seqNo || direction || IV || ciphertext]` üzerinden HMAC-SHA256 üretilir ve alıcıda sabit zamanlı (`MessageDigest.isEqual`) doğrulanır.
  - **Replay Koruması:** Saat kayması (clock skew) riskini önlemek için zaman damgası yerine her yönde (`DIR_C2S`, `DIR_S2C`) sıkı artan 64-bit `sequenceNumber` sayacı kullanılır; eski veya tekrarlanan paketler `ReplayException` ile reddedilir.
- **Parçalı PDF Transferi, Şifreli ACK ve Canlı Test Araçları:**
  - Büyük PDF dosyaları `64 KB` parçalara (`TYPE_PDF_START`, `TYPE_PDF_CHUNK`, `TYPE_PDF_END`) bölünerek ilerleme çubuğuyla aktarılır ve her teslim sonrası şifreli `TYPE_ACK` döner.
  - Arayüzdeki **1-Bit Kurcalama Testi** butonu şifreli gövdeden tek bir biti bozarak sunucunun paketi deşifre etmeden `HMAC REDDI` ile reddettiğini canlı kanıtlar.
  - **10'lu Ağ Benchmark (CSV)** butonu 4 algoritmayı gerçek TCP bağlantısı üzerinden 1 ısınma + 10 ölçüm turuyla ölçüp `benchmark_results.csv` dosyasına kaydeder.

---

## 2. Teknoloji Yığını ve Bağımlılıklar

| Bileşen | Teknoloji / Kütüphane | Sürüm |

| Programlama Dili | Java (JDK LTS) | `17` / `21` |
| Derleme ve Paketleme | Apache Maven (`maven-dependency-plugin`) | `3.8.0+` |
| Kuantum Sonrası Kriptografi | Bouncy Castle (`bcprov-jdk18on`) | `1.78.1` |
| Masaüstü Arayüzü | Java Swing + FlatLaf (`flatlaf`) | `3.7.2` |
| Ağ İletişimi | Java TCP Sockets (`DataInputStream` / `DataOutputStream`) | Standart API |
| Ağ Trafik Analizi | Wireshark | `4.x` |

---

## 3. Proje Klasör Yapısı

```text
Kriptoloji-Odevi/
├── pom.xml                                        # Maven bağımlılıkları ve target/lib/ paketleme ayarları
├── README.md                                      # Kurulum, çalıştırma ve proje dokümantasyonu
├── Bilgi_Guvenligi_Ve_Kriptoloji_Proje_Raporu.pdf # Proje teknik raporu
├── test_ciktilari/                                # Gerçek çoklu bilgisayar Wireshark kayıtları ve benchmark CSV
│   ├── benchmark_results.csv
│   ├── sunucu_guvensiz.pcapng
│   ├── istemci_guvensiz.pcapng
│   ├── sunucu_guvenli.pcapng
│   └── istemci_guvenli.pcapng
└── src/main/
    ├── resources/
    │   ├── server_dilithium.pub                   # İstemcide sabitlenmiş (pinned) Dilithium3 sunucu açık anahtarı
    │   └── server_dilithium.key                   # Sunucu Dilithium3 imza anahtarı (demo/geliştirme ortamı)
    └── java/com/kriptoloji/
        ├── crypto/                                # ManualAesEngine, StandardAesEngine, KeyExchangeService,
        │                                          # PqcSignatureService, KeyDerivationService, SecurePacketHelper,
        │                                          # AesComparisonTest...
        ├── protocol/                              # ProtocolV2 (ikili çerçeve, replay/HMAC entegrasyonu)
        ├── server/                                # Server (merkezi çoklu istemci TCP sunucusu)
        ├── client/                                # SocketClientBridge, NetworkBenchmarkService
        └── ui/                                    # ClientUI (FlatLaf Açık/Koyu temalı Swing arayüzü)
```

---

## 4. Kurulum ve Derleme

### Gereksinimler
- **JDK 17 veya 21** (`java -version`)
- **Apache Maven 3.8+** (`mvn -version`) *(veya VS Code / IntelliJ IDEA yerleşik Maven desteği)*

### Depoyu Klonlama ve Derleme
```bash
git clone [https://github.com/fatihmcelik/Kriptoloji-Odevi.git](https://github.com/fatihmcelik/Kriptoloji-Odevi.git)
cd Kriptoloji-Odevi
mvn clean package
```

> **Not:** Bouncy Castle sağlayıcısının JCE dijital imzasının bozulmaması için tekil fat-JAR yerine `maven-dependency-plugin` ile bağımlılıkların `target/lib/` klasörüne çıkarıldığı yapı kullanılmıştır.

---

## 5. Hangi Bilgisayarda Hangi Program Çalıştırılır?

Sistem, aynı yerel ağa (Wi-Fi veya mobil erişim noktası / hotspot) bağlı en az 2 bilgisayar üzerinde aşağıdaki düzende çalıştırılır:

| Bilgisayar | Çalıştırılacak Sınıf | Görevi 

| **Bilgisayar 2 (Sunucu)** | `com.kriptoloji.server.Server` | TCP `5000` portunu dinler, Dilithium3 ile imzalı el sıkışma yapar, şifreli mesaj ve 64 KB parçalı PDF'leri yönlendirir 
| **Bilgisayar 1 (İstemci 1)** | `com.kriptoloji.ui.ClientUI` | Sunucuya bağlanır; mesaj/PDF gönderir, 1-Bit Kurcalama Testi ve 10'lu Ağ Benchmark çalıştırır 
| **Bilgisayar 3 (İstemci 2)** | `com.kriptoloji.ui.ClientUI` | Sunucuya bağlanır; mesaj ve PDF alır/gönderir 

*(İki bilgisayarla test edilirken istemci bilgisayarında iki ayrı `ClientUI` penceresi açılabilir.)*

### Adım 1 — Sunucu Bilgisayarında Güvenlik Duvarı ve Başlatma

1. Sunucu bilgisayarının yerel IPv4 adresini öğrenin:
   - Windows: `ipconfig`
   - macOS / Linux: `ifconfig` veya `ip addr`
2. **Windows Güvenlik Duvarı (TCP 5000):** PowerShell'i **Yönetici olarak** açıp gelen bağlantı kuralını ekleyin:
   ```powershell
   New-NetFirewallRule -DisplayName "Kriptoloji-TCP-5000" -Direction Inbound -Protocol TCP -LocalPort 5000 -Profile Any -Action Allow
   ```
   *(macOS kullanıyorsanız AirPlay Alıcısı 5000 portunu kullandığı için kapatın veya sunucuyu farklı portla başlatın: `... Server 5001`.)*
3. Sunucuyu başlatın:
   ```bash
   # Windows
   java -cp "target/classes;target/lib/*" com.kriptoloji.server.Server 5000

   # macOS / Linux
   java -cp "target/classes:target/lib/*" com.kriptoloji.server.Server 5000
   ```
   *(Alternatif olarak VS Code veya IntelliJ IDEA üzerinden `Server.java` → `Run` ile doğrudan çalıştırabilirsiniz.)*

### Adım 2 — İstemci Bilgisayarlarında Arayüzü Başlatma

```bash
# Windows
java -cp "target/classes;target/lib/*" com.kriptoloji.ui.ClientUI

# macOS / Linux
java -cp "target/classes:target/lib/*" com.kriptoloji.ui.ClientUI
```

1. **Sunucu IP** kutusuna sunucu bilgisayarının IPv4 adresini (ör. `10.191.33.134`), **Port** alanına `5000` yazın.
2. **İstemci Adı**, **Mod** (`Güvensiz Mod` / `Güvenli Mod`), **Anahtar Dağıtımı** (`RSA-2048`, `Diffie-Hellman (2048-bit)`, `ECC (ECDH - secp256r1)`, `Kyber (ML-KEM-768)`), **AES Motoru** (`Manuel AES-128` / `Standart JCA`) ve **PQC İmza (Dilithium3)** ayarlarını seçip **Bağlan**'a basın.
3. Metin gönderin veya **PDF Seç & Gönder** ile dosya aktarın.
4. Bütünlük doğrulamasını canlı görmek için **1-Bit Kurcalama Testi** butonuna basın (`HMAC REDDI` alınır ve oturum sonraki geçerli mesajla sorunsuz devam eder).
5. 4 algoritmanın gerçek ağ performansını ölçmek için **10'lu Ağ Benchmark (CSV)** butonuna basın.

### Adım 3 — Manuel AES Doğrulama ve Hız Testlerini Çalıştırma

NIST FIPS-197, NIST SP 800-38A CBC, padding sınır testleri, Manuel–JCA eşitlik doğrulaması ve hız karşılaştırmasını çalıştırmak için:

```bash
# Windows
java -cp "target/classes;target/lib/*" com.kriptoloji.crypto.AesComparisonTest

# macOS / Linux
java -cp "target/classes:target/lib/*" com.kriptoloji.crypto.AesComparisonTest
```

---

## 6. Wireshark Paket Analizi Adımları

1. Hem **Sunucu** hem de **İstemci** bilgisayarında Wireshark açılır ve ortak ağ arayüzü (`Wi-Fi`) seçilir.
2. Görüntüleme filtresine `tcp.port == 5000` yazılır.
3. Önce **Güvensiz Mod**, ardından **Güvenli Mod** trafiği yakalanıp **File → Export Specified Packets (Displayed)** seçeneğiyle kaydedilir.
4. Herhangi bir veri paketine sağ tıklayıp **Follow → TCP Stream** açıldığında:
   - Güvensiz modda mesajlar ve `%PDF-1.x` başlığı açık metin olarak okunur.
   - Güvenli modda el sıkışma paketlerinin ardından tüm metin/PDF verilerinin yüksek entropili şifreli baytlar ve 32 byte HMAC-SHA256 etiketinden oluştuğu görülür.

---

## 7. Ölçüm Sonuçları Özeti

### 4 Anahtar Dağıtım Algoritması — 10 Tekrarlı Gerçek Ağ Ölçümü (`test_ciktilari/benchmark_results.csv`)

| Algoritma | Ort. Anahtar Üretim | Ort. Ağ El Sıkışma | Temel El Sıkışma | Dilithium3 İmza | Toplam Veri | Forward Secrecy |

| **RSA-2048** | 93,75 ms | 126,40 ms | 550 B | 3.309 B | 3.859 B | Hayır (Statik anahtar riski) |
| **Diffie-Hellman (2048-bit)** | 1,03 ms | 30,35 ms | 1.113 B | 3.309 B | 4.422 B | Evet (Ephemeral) |
| **ECC (ECDH - secp256r1)** | 0,79 ms | 23,02 ms | 182 B | 3.309 B | 3.491 B | Evet (Ephemeral) |
| **Kyber (ML-KEM-768)** | 0,34 ms | 25,10 ms | 2.272 B | 3.309 B | 5.581 B | Evet (Ephemeral) |

### Manuel AES-128 vs. Standart JCA AES-128 Hız ve Doğrulama Özeti

| Veri Boyutu | Şifreli Boyut | Manuel AES Enc | Manuel AES Dec | Standart JCA Enc | Byte-Byte Doğrulama |

| **64 B** | 80 B | 0,057 ms | 0,066 ms | 0,399 ms | Başarılı |
| **1 KB** | 1.040 B | 0,255 ms | 0,381 ms | 0,240 ms | Başarılı |
| **100 KB** | 102.416 B | 12,966 ms | 17,637 ms | 0,559 ms | Başarılı |
| **1 MB** | 1.048.592 B | 137,352 ms | 200,775 ms | 3,585 ms | Başarılı |

---

## 8. Teslim Edilen Dosyalar

-`Bilgi_Guvenligi_Ve_Kriptoloji_Proje_Raporu.pdf` — Proje teknik raporu
- `test_ciktilari/sunucu_guvensiz.pcapng` — Güvensiz mod sunucu Wireshark kaydı
- `test_ciktilari/istemci_guvensiz.pcapng` — Güvensiz mod istemci Wireshark kaydı
- `test_ciktilari/sunucu_guvenli.pcapng` — Güvenli mod sunucu Wireshark kaydı
- `test_ciktilari/istemci_guvenli.pcapng` — Güvenli mod istemci Wireshark kaydı
- `test_ciktilari/benchmark_results.csv` — 4 algoritmanın 10 tekrarlı gerçek ağ ölçüm verileri

---

## 9. Grup Üyeleri ve Görev Dağılımı

| Grup Üyesi | Öğrenci No | Sorumlu Olduğu Modüller ve Katkılar |
| **Fatih Muhammed Çelik** | 445852 | Proje yönetimi, `Server.java`, `SocketClientBridge.java`, `ProtocolV2.java`, `NetworkBenchmarkService.java`, 64 KB parçalı PDF yönlendirme, şifreli ACK, çoklu bilgisayar & Wireshark testleri |
| **Bahattin Adıyaman** | 445855 | `ManualAesEngine.java`, `AesConstants.java`, `StandardAesEngine.java`, `AesPacketHelper.java`, `KeyDerivationService.java` (HKDF-SHA256), `SecurePacketHelper.java` (Encrypt-then-MAC + Replay + `tamperOneBit`), `AesComparisonTest.java` |
| **Nestan Hamza Çetin** | 445858 | `KeyExchangeService.java` (RSA-2048, DH-2048, ECDH, Kyber-768), `KeyExchangeAlgorithm.java`, `KeyExchangeResult.java`, `PqcSignatureService.java` (Dilithium3 sabit açık anahtar), FlatLaf destekli `ClientUI.java` arayüzü |