package com.kriptoloji.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

public class AesComparisonTest {

    public static void main(String[] args) throws Exception {
        AesEngine manualAes = new ManualAesEngine();
        AesEngine standardAes = new StandardAesEngine();
        SecureRandom random = new SecureRandom();

        System.out.println("===================================================================================");
        System.out.println("1. NIST FIPS 197 STANDART TEST VEKTÖRÜ DOĞRULAMASI (TEK BLOK ÇEKİRDEK TESTİ)");
        System.out.println("===================================================================================");
        byte[] nistKey = hexToBytes("2B7E151628AED2A6ABF7158809CF4F3C");
        byte[] nistPlain = hexToBytes("3243F6A8885A308D313198A2E0370734");
        byte[] expectedNistCipher = hexToBytes("3925841D02DC09FBDC118597196A0B32");
        byte[] zeroIv = new byte[16];

        byte[] manualNistFull = manualAes.encrypt(nistPlain, nistKey, zeroIv);
        byte[] manualNistFirstBlock = Arrays.copyOfRange(manualNistFull, 0, 16);

        boolean fipsMatch = Arrays.equals(expectedNistCipher, manualNistFirstBlock);
        System.out.println("NIST Anahtar (128-bit)   : " + bytesToHex(nistKey));
        System.out.println("NIST Açık Blok (16 B)    : " + bytesToHex(nistPlain));
        System.out.println("Beklenen Resmi Çıktı     : " + bytesToHex(expectedNistCipher));
        System.out.println("Manuel AES Çıktısı       : " + bytesToHex(manualNistFirstBlock));
        System.out.println("NIST FIPS 197 Uyumu      : " + (fipsMatch ? "TAM UYUMLU (BAŞARILI)" : "HATALI!"));
        if (!fipsMatch) throw new AssertionError("NIST FIPS 197 vektörü eşleşmedi!");

        System.out.println("\n===================================================================================");
        System.out.println("2. NIST SP 800-38A CBC TEST VEKTÖRÜ DOĞRULAMASI (4 BLOKLU ZİNCİRLEME)");
        System.out.println("===================================================================================");
        // NIST SP 800-38A F.2.1 CBC-AES128.Encrypt resmi test vektörü
        byte[] sp800Iv = hexToBytes("000102030405060708090A0B0C0D0E0F");
        byte[] sp800Plain = hexToBytes(
                "6BC1BEE22E409F96E93D7E117393172A" +
                "AE2D8A571E03AC9C9EB76FAC45AF8E51" +
                "30C81C46A35CE411E5FBC1191A0A52EF" +
                "F69F2445DF4F9B17AD2B417BE66C3710"
        );
        byte[] expectedSp800Cbc = hexToBytes(
                "7649ABAC8119B246CEE98E9B12E9197D" +
                "5086CB9B507219EE95DB113A917678B2" +
                "73BED6B8E3C1743B7116E69E22229516" +
                "3FF1CAA1681FAC09120ECA307586E1A7"
        );

        byte[] manualCbcFull = manualAes.encrypt(sp800Plain, nistKey, sp800Iv);
        byte[] manualCbcFirst64 = Arrays.copyOfRange(manualCbcFull, 0, 64);

        boolean sp800Match = Arrays.equals(expectedSp800Cbc, manualCbcFirst64);
        System.out.println("NIST SP 800-38A IV       : " + bytesToHex(sp800Iv));
        System.out.println("Beklenen Son Blok (4.)   : " + bytesToHex(Arrays.copyOfRange(expectedSp800Cbc, 48, 64)));
        System.out.println("Manuel AES Son Blok (4.) : " + bytesToHex(Arrays.copyOfRange(manualCbcFirst64, 48, 64)));
        System.out.println("NIST SP 800-38A CBC Uyumu: " + (sp800Match ? "TAM UYUMLU (BAŞARILI)" : "HATALI!"));
        if (!sp800Match) throw new AssertionError("NIST SP 800-38A CBC vektörü eşleşmedi!");

        System.out.println("\n===================================================================================");
        System.out.println("3. PADDING SINIRLARI (0, 1, 16 BYTE) VE SABİT IV İLE MANUEL == JCA EŞİTLİK TESTİ");
        System.out.println("===================================================================================");
        byte[] fixedKey = "Kriptoloji2026!!".getBytes(StandardCharsets.UTF_8);
        byte[] fixedIv  = "SabitTestIV12345".getBytes(StandardCharsets.UTF_8);
        int[] boundarySizes = {0, 1, 15, 16, 17, 32};

        for (int size : boundarySizes) {
            byte[] input = new byte[size];
            random.nextBytes(input);

            byte[] manEnc = manualAes.encrypt(input, fixedKey, fixedIv);
            byte[] jcaEnc = standardAes.encrypt(input, fixedKey, fixedIv);
            byte[] manDec = manualAes.decrypt(manEnc, fixedKey, fixedIv);

            boolean encIdentical = Arrays.equals(manEnc, jcaEnc);
            boolean decIdentical = Arrays.equals(input, manDec);
            int expectedPaddedLen = ((size / 16) + 1) * 16;

            System.out.printf("Girdi: %2d B -> Şifreli: %2d B (Beklenen: %2d B) | Manuel == JCA: %-6s | Çözme: %s%n",
                    size, manEnc.length, expectedPaddedLen,
                    encIdentical ? "EVET" : "HAYIR",
                    decIdentical ? "BAŞARILI" : "HATA");

            if (!encIdentical || !decIdentical || manEnc.length != expectedPaddedLen) {
                throw new AssertionError("Padding sınır testi başarısız oldu: boyut=" + size);
            }
        }

        System.out.println("\n===================================================================================");
        System.out.println("4. PADDING, ÇALIŞMA MODU (ECB vs CBC) VE RASTGELE IV FARK ANALİZİ");
        System.out.println("===================================================================================");
        byte[] iv1 = new byte[16];
        byte[] iv2 = new byte[16];
        random.nextBytes(iv1);
        random.nextBytes(iv2);

        String sampleText = "KTU Of Teknoloji Fakultesi - Kriptoloji Projesi AES-128 Testi (ğüşiöç)";
        byte[] plaintext = sampleText.getBytes(StandardCharsets.UTF_8);

        byte[] manualCipher1 = manualAes.encrypt(plaintext, fixedKey, iv1);
        byte[] standardCipher1 = standardAes.encrypt(plaintext, fixedKey, iv1);
        byte[] manualCipher2 = manualAes.encrypt(plaintext, fixedKey, iv2);

        System.out.println("A) PKCS#7 Padding Etkisi:");
        System.out.println("   - Ham veri boyutu             : " + plaintext.length + " byte");
        System.out.println("   - Şifreli veri boyutu         : " + manualCipher1.length + " byte (16'nın katına tamamlandı)");
        System.out.println("   - JCA Kütüphanesiyle Eşleşme : " + (Arrays.equals(manualCipher1, standardCipher1) ? "EVET (Byte-Byte Birebir Aynı)" : "HAYIR"));

        System.out.println("\nB) Rastgele IV (Initialization Vector) Etkisi:");
        System.out.println("   - IV-1 ile şifreli ilk blok   : " + bytesToHex(Arrays.copyOf(manualCipher1, 16)));
        System.out.println("   - IV-2 ile şifreli ilk blok   : " + bytesToHex(Arrays.copyOf(manualCipher2, 16)));

        byte[] repeatingBlocks = "BLOK_AYNI_VERI__BLOK_AYNI_VERI__".getBytes(StandardCharsets.UTF_8);
        Cipher ecbCipher = Cipher.getInstance("AES/ECB/NoPadding");
        ecbCipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(fixedKey, "AES"));
        byte[] ecbOut = ecbCipher.doFinal(repeatingBlocks);
        byte[] cbcOut = manualAes.encrypt(repeatingBlocks, fixedKey, iv1);

        System.out.println("\nC) Çalışma Modu Farkı (İki Özdeş 16-Byte Blok İçin):");
        System.out.println("   - ECB Blok 1 vs Blok 2        : " + bytesToHex(Arrays.copyOfRange(ecbOut, 0, 16)) + " == " + bytesToHex(Arrays.copyOfRange(ecbOut, 16, 32)) + " (AYNI - Güvensiz)");
        System.out.println("   - CBC Blok 1 vs Blok 2        : " + bytesToHex(Arrays.copyOfRange(cbcOut, 0, 16)) + " != " + bytesToHex(Arrays.copyOfRange(cbcOut, 16, 32)) + " (FARKLI - Güvenli)");

        System.out.println("\n===================================================================================");
        System.out.println("5. HKDF-SHA256 YÖN BAZLI ANAHTAR TÜRETME VE SALDIRI REDDİ TESTLERİ");
        System.out.println("===================================================================================");
        byte[] sharedSecret = hexToBytes("0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20");
        KeyDerivationService.SessionKeys keys = KeyDerivationService.deriveSessionKeys(sharedSecret);

        System.out.println("HKDF C2S_ENC (16B) != S2C_ENC (16B) : " + (!Arrays.equals(keys.c2sEnc, keys.s2cEnc) ? "DOĞRULANDI" : "HATA"));
        System.out.println("HKDF C2S_MAC (32B) != S2C_MAC (32B) : " + (!Arrays.equals(keys.c2sMac, keys.s2cMac) ? "DOĞRULANDI" : "HATA"));

        byte[] msg = "Gizli PDF Parçası #1".getBytes(StandardCharsets.UTF_8);
        byte packetType = 1;
        long seqNum = 1L;

        byte[] validPacket = SecurePacketHelper.pack(
                manualAes, packetType, seqNum, SecurePacketHelper.DIR_C2S, msg, keys.c2sEnc, keys.c2sMac);

        // A) Geçerli paket çözme
        byte[] unpacked = SecurePacketHelper.unpack(
                manualAes, validPacket, packetType, seqNum, SecurePacketHelper.DIR_C2S, keys.c2sEnc, keys.c2sMac);
        System.out.println("A) Geçerli Paket Doğrulama & Çözme   : " + (Arrays.equals(msg, unpacked) ? "BAŞARILI" : "HATA"));

        // B) 1-Bit Kurcalama (Tamper) Saldırısı Reddi
        byte[] tamperedPacket = SecurePacketHelper.tamperOneBit(validPacket);
        boolean tamperRejected = expectSecurityFailure(() ->
                SecurePacketHelper.unpack(manualAes, tamperedPacket, packetType, seqNum, SecurePacketHelper.DIR_C2S, keys.c2sEnc, keys.c2sMac));
        System.out.println("B) 1-Bit Kurcalanmış Paket Reddi     : " + (tamperRejected ? "REDDEDİLDİ (BAŞARILI)" : "GÜVENLİK AÇIĞI!"));

        // C) Replay (Aynı paketi tekrar gönderme / sıra numarası uyuşmazlığı) Reddi
        boolean replayRejected = expectSecurityFailure(() ->
                SecurePacketHelper.unpack(manualAes, validPacket, packetType, seqNum + 1, SecurePacketHelper.DIR_C2S, keys.c2sEnc, keys.c2sMac));
        System.out.println("C) Replay (Tekrar) Paket Reddi       : " + (replayRejected ? "REDDEDİLDİ (BAŞARILI)" : "GÜVENLİK AÇIĞI!"));

        // D) Reflection (Yansıtma - C2S paketini S2C olarak yutturma) Reddi
        boolean reflectionRejected = expectSecurityFailure(() ->
                SecurePacketHelper.unpack(manualAes, validPacket, packetType, seqNum, SecurePacketHelper.DIR_S2C, keys.s2cEnc, keys.s2cMac));
        System.out.println("D) Yansıtma (Reflection) Paket Reddi : " + (reflectionRejected ? "REDDEDİLDİ (BAŞARILI)" : "GÜVENLİK AÇIĞI!"));

        System.out.println("\n===================================================================================");
        System.out.println("6. ÇOK BOYUTLU PERFORMANS VE DOĞRULAMA TABLOSU (10 ÖLÇÜM ORTALAMASI)");
        System.out.println("===================================================================================");
        int[] testSizes = {64, 1024, 100 * 1024, 1024 * 1024, 5 * 1024 * 1024};
        String[] sizeLabels = {
            "64 Byte (Kısa Mesaj)",
            "1 KB (Uzun Metin)",
            "100 KB (Küçük PDF)",
            "1 MB (Orta PDF)",
            "5 MB (Büyük PDF)"
        };

        // JVM JIT Warm-up
        byte[] warmupData = new byte[64 * 1024];
        random.nextBytes(warmupData);
        for (int w = 0; w < 5; w++) {
            byte[] c = manualAes.encrypt(warmupData, fixedKey, iv1);
            manualAes.decrypt(c, fixedKey, iv1);
            standardAes.encrypt(warmupData, fixedKey, iv1);
        }

        System.out.printf("%-22s | %-11s | %-13s | %-13s | %-13s | %-11s%n",
                "Veri Tipi / Boyut", "Şifreli (B)", "Manuel Enc", "Manuel Dec", "JCA Enc", "Doğrulama");
        System.out.println("---------------------------------------------------------------------------------------------------");

        int iterations = 10;
        for (int idx = 0; idx < testSizes.length; idx++) {
            byte[] data = new byte[testSizes[idx]];
            random.nextBytes(data);

            long manEncNs = 0, manDecNs = 0, jcaEncNs = 0;
            byte[] lastManCipher = null;
            byte[] lastJcaCipher = null;
            byte[] lastManPlain = null;

            for (int i = 0; i < iterations; i++) {
                long t1 = System.nanoTime();
                lastManCipher = manualAes.encrypt(data, fixedKey, iv1);
                long t2 = System.nanoTime();
                lastManPlain = manualAes.decrypt(lastManCipher, fixedKey, iv1);
                long t3 = System.nanoTime();
                lastJcaCipher = standardAes.encrypt(data, fixedKey, iv1);
                long t4 = System.nanoTime();

                manEncNs += (t2 - t1);
                manDecNs += (t3 - t2);
                jcaEncNs += (t4 - t3);
            }

            double avgManEncMs = (manEncNs / (double) iterations) / 1_000_000.0;
            double avgManDecMs = (manDecNs / (double) iterations) / 1_000_000.0;
            double avgJcaEncMs = (jcaEncNs / (double) iterations) / 1_000_000.0;

            boolean verified = Arrays.equals(lastManCipher, lastJcaCipher) && Arrays.equals(data, lastManPlain);

            System.out.printf("%-22s | %-11d | %10.3f ms | %10.3f ms | %10.3f ms | %-11s%n",
                    sizeLabels[idx],
                    lastManCipher.length,
                    avgManEncMs,
                    avgManDecMs,
                    avgJcaEncMs,
                    verified ? "BAŞARILI" : "HATA");
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static boolean expectSecurityFailure(ThrowingRunnable action) {
        try {
            action.run();
            return false;
        } catch (SecurityException e) {
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                    + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }
}