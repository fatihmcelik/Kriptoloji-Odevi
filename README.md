# Güvenli Haberleşme Sistemi (Sunucu - İstemci | Protokol V2)

Karadeniz Teknik Üniversitesi - Of Teknoloji Fakültesi, Yazılım Mühendisliği Bölümü  
Ders: Bilgi Güvenliği ve Kriptoloji  
Ders Yürütücüsü: Dr. Hakan Aydın

Bu proje, iki veya daha fazla istemcinin birbirine doğrudan bağlanmadan merkezi bir TCP sunucusu üzerinden Güvensiz Mod ve Güvenli Mod (Protokol V2) seçenekleriyle metin mesajı ve parçalı PDF dosyası paylaşmasını sağlayan masaüstü haberleşme uygulamasıdır.

## Teknoloji Yığını

| Bileşen | Teknoloji / Kütüphane | Sürüm |
| --- | --- | --- |
| Programlama Dili | Java (JDK LTS) | 17 / 21 |
| Derleme ve Paketleme | Apache Maven | 3.8.0+ |
| PQC Kriptografi | Bouncy Castle (bcprov-jdk18on) | 1.78.1 |
| Masaüstü Arayüzü | Java Swing + FlatLaf | 3.7.2 |
| Ağ Haberleşmesi | Java TCP Sockets (Port 5000) | Standart API |
| Ağ Trafik Analizi | Wireshark | 4.x |

## Güvenlik Mimarisi Özeti

| Katman | Kullanılan Yöntem | Açıklama |
| --- | --- | --- |
| Ağ Topolojisi | Merkezi TCP Sunucu (Yıldız) | İstemciler birbirinin IP adresini bilmez; sunucu veriyi çözüp alıcının anahtarıyla yeniden şifreler |
| Anahtar Dağıtımı | RSA-2048, DH-2048, ECDH (secp256r1), Kyber (ML-KEM-768) | Oturum başında ortak AES-128 sırrını güvenli biçimde paylaşır |
| Sunucu Doğrulama | Dilithium3 (Sabit Açık Anahtar) | Sunucu açık anahtarını imzalayarak MITM saldırılarını önler |
| Anahtar Ayrımı | HKDF-SHA256 (RFC 5869) | Ortak sırdan 4 bağımsız anahtar (c2sEnc, c2sMac, s2cEnc, s2cMac) türetir |
| Veri Şifreleme | Kütüphanesiz Manuel AES-128 (CBC + PKCS#7) | Metin ve 64 KB PDF parçalarını rastgele 16 byte IV ile şifreler |
| Bütünlük ve Replay | Encrypt-then-MAC (HMAC-SHA256) + 64-bit seqNo | Kurcalama, yansıtma ve tekrar saldırılarını deşifre öncesinde reddeder |
| Doğrulama Araçları | 1-Bit Kurcalama Testi ve 10'lu Ağ Benchmark | Canlı HMAC reddi gösterimi ve gerçek ağ CSV performans kaydı |

## Proje Dosya Yapısı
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
        │                                          # AesComparisonTest
        ├── protocol/                              # ProtocolV2 (ikili çerçeve, replay/HMAC entegrasyonu)
        ├── server/                                # Server (merkezi çoklu istemci TCP sunucusu)
        ├── client/                                # SocketClientBridge, NetworkBenchmarkService
        └── ui/                                    # ClientUI (FlatLaf Açık/Koyu temalı Swing arayüzü)
```

---
## Kurulum ve Derleme

Gereksinimler: JDK 17 veya 21, Apache Maven 3.8+ (veya IDE yerleşik Maven desteği).

```bash
git clone [https://github.com/fatihmcelik/Kriptoloji-Odevi.git](https://github.com/fatihmcelik/Kriptoloji-Odevi.git)
cd Kriptoloji-Odevi
mvn clean package
```

Not: Bouncy Castle sağlayıcısının JCE dijital imzasının bozulmaması için bağımlılıklar fat-JAR yerine `target/lib/` klasörüne çıkarılarak paketlenmiştir.

## Hangi Bilgisayarda Hangi Program Çalıştırılır?

Tüm bilgisayarlar aynı yerel ağa (Wi-Fi veya telefon erişim noktası) bağlanır. İki bilgisayarla test yapılırken istemci bilgisayarında iki ayrı `ClientUI` penceresi açılabilir.

| Bilgisayar | Çalıştırılacak Sınıf | Görev | 
| --- | --- | --- | --- |
| Bilgisayar 2 (Sunucu) | com.kriptoloji.server.Server | TCP 5000 portunu dinler, imzalı el sıkışma yapar, mesaj ve 64 KB PDF parçalarını yönlendirir | 
| Bilgisayar 1 (İstemci 1) | com.kriptoloji.ui.ClientUI | Sunucuya bağlanır; mesaj/PDF, 1-Bit Kurcalama Testi ve 10'lu Ağ Benchmark çalıştırır | 
| Bilgisayar 3 (İstemci 2) | com.kriptoloji.ui.ClientUI | Sunucuya bağlanır; mesaj ve PDF alır/gönderir | 

### 1. Sunucu Bilgisayarında Başlatma

Windows Güvenlik Duvarı üzerinde TCP 5000 portunu açmak için PowerShell'i Yönetici olarak çalıştırın:

```powershell
New-NetFirewallRule -DisplayName "Kriptoloji-TCP-5000" -Direction Inbound -Protocol TCP -LocalPort 5000 -Profile Any -Action Allow
```

macOS ortamında AirPlay Alıcısı 5000 portunu kullanıyorsa kapatın veya sunucuyu farklı bir portla başlatın. Ardından sunucuyu çalıştırın:

```bash
# Windows
java -cp "target/classes;target/lib/*" com.kriptoloji.server.Server 5000

# macOS / Linux
java -cp "target/classes:target/lib/*" com.kriptoloji.server.Server 5000
```

### 2. İstemci Bilgisayarlarında Başlatma

```bash
# Windows
java -cp "target/classes;target/lib/*" com.kriptoloji.ui.ClientUI

# macOS / Linux
java -cp "target/classes:target/lib/*" com.kriptoloji.ui.ClientUI
```

1. Sunucu IP alanına sunucu bilgisayarının IPv4 adresini (`ipconfig` veya `ifconfig`), Port alanına `5000` yazın.
2. Mod, Anahtar Dağıtımı, AES Motoru ve PQC İmza (Dilithium3) ayarlarını seçip Bağlan butonuna basın.
3. Bütünlük doğrulaması için 1-Bit Kurcalama Testi, 4 algoritmalı gerçek ağ ölçümü için 10'lu Ağ Benchmark (CSV) butonunu kullanın.

### 3. Manuel AES Doğrulama Testini Çalıştırma

```bash
# Windows
java -cp "target/classes;target/lib/*" com.kriptoloji.crypto.AesComparisonTest

# macOS / Linux
java -cp "target/classes:target/lib/*" com.kriptoloji.crypto.AesComparisonTest
```

## Ölçüm Sonuçları

### Anahtar Dağıtım Algoritmaları (10 Tekrarlı Gerçek Ağ Ortalaması)

| Algoritma | Anahtar Üretim | Ağ El Sıkışma | Temel Paket | Dilithium3 İmza | Toplam Veri | Forward Secrecy |
| --- | --- | --- | --- | --- | --- | --- |
| RSA-2048 | 93,75 ms | 126,40 ms | 550 B | 3.309 B | 3.859 B | Hayır (Statik anahtar riski) |
| Diffie-Hellman (2048-bit) | 1,03 ms | 30,35 ms | 1.113 B | 3.309 B | 4.422 B | Evet (Ephemeral) |
| ECC (ECDH - secp256r1) | 0,79 ms | 23,02 ms | 182 B | 3.309 B | 3.491 B | Evet (Ephemeral) |
| Kyber (ML-KEM-768) | 0,34 ms | 25,10 ms | 2.272 B | 3.309 B | 5.581 B | Evet (Ephemeral) |

### Manuel AES-128 ve Standart JCA Karşılaştırması (10 Ölçüm Ortalaması)

| Veri Boyutu | Şifreli Boyut | Manuel Enc | Manuel Dec | JCA Enc | Byte-Byte Doğrulama |
| --- | --- | --- | --- | --- | --- |
| 64 B | 80 B | 0,057 ms | 0,066 ms | 0,399 ms | Başarılı |
| 1 KB | 1.040 B | 0,255 ms | 0,381 ms | 0,240 ms | Başarılı |
| 100 KB | 102.416 B | 12,966 ms | 17,637 ms | 0,559 ms | Başarılı |
| 1 MB | 1.048.592 B | 137,352 ms | 200,775 ms | 3,585 ms | Başarılı |

## Wireshark Paket Analizi

| Mod | Kayıt Dosyaları (test_ciktilari/) | Filtre | Follow TCP Stream Gözlemi |
| --- | --- | --- | --- |
| Güvensiz Mod | sunucu_guvensiz.pcapng, istemci_guvensiz.pcapng | tcp.port == 5000 | Mesajlar ve %PDF-1.4 başlığı açık metin olarak okunur |
| Güvenli Mod | sunucu_guvenli.pcapng, istemci_guvenli.pcapng | tcp.port == 5000 | El sıkışma sonrası tüm veri şifreli baytlar ve 32 B HMAC etiketi içerir |

## Grup Üyeleri ve Görev Dağılımı

| Ad Soyad | Öğrenci No | Sorumlu Olduğu Modüller |
| --- | --- | --- |
| Fatih Muhammed Çelik | 445852 | Proje yönetimi, Server, SocketClientBridge, ProtocolV2, NetworkBenchmarkService, 64 KB parçalı PDF, şifreli ACK, çoklu bilgisayar ve Wireshark testleri |
| Bahattin Adıyaman | 445855 | ManualAesEngine, AesConstants, StandardAesEngine, KeyDerivationService (HKDF), SecurePacketHelper (HMAC, Replay, tamperOneBit), AesComparisonTest |
| Nestan Hamza Çetin | 445858 | KeyExchangeService (RSA-2048, DH-2048, ECDH, Kyber-768), PqcSignatureService (Dilithium3), FlatLaf destekli ClientUI arayüzü |