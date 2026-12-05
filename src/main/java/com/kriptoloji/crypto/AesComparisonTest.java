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

        System.out.println("===================================================================================");
        System.out.println("1. NIST FIPS 197 STANDART TEST VEKTÖRÜ DOĞRULAMASI (ÇEKİRDEK TESTİ)");
        System.out.println("===================================================================================");
        byte[] nistKey = hexToBytes("2B7E151628AED2A6ABF7158809CF4F3C");
        byte[] nistPlain = hexToBytes("3243F6A8885A308D313198A2E0370734");
        byte[] expectedNistCipher = hexToBytes("3925841D02DC09FBDC118597196A0B32");
        byte[] zeroIv = new byte[16];

        byte[] manualNistFull = manualAes.encrypt(nistPlain, nistKey, zeroIv);
        byte[] manualNistFirstBlock = Arrays.copyOfRange(manualNistFull, 0, 16);

        System.out.println("NIST Anahtar (128-bit)   : " + bytesToHex(nistKey));
        System.out.println("NIST Açık Blok (16 B)    : " + bytesToHex(nistPlain));
        System.out.println("Beklenen Resmi Çıktı     : " + bytesToHex(expectedNistCipher));
        System.out.println("Manuel AES Çıktısı       : " + bytesToHex(manualNistFirstBlock));
        System.out.println("NIST FIPS 197 Uyumu      : " + (Arrays.equals(expectedNistCipher, manualNistFirstBlock) ? "TAM UYUMLU (BAŞARILI)" : "HATALI!"));

        System.out.println("\n===================================================================================");
        System.out.println("2. PADDING, ÇALIŞMA MODU (ECB vs CBC) VE IV FARK ANALİZİ");
        System.out.println("===================================================================================");
        byte[] key = "Kriptoloji2026!!".getBytes(StandardCharsets.UTF_8);
        byte[] iv1 = new byte[16];
        byte[] iv2 = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv1);
        random.nextBytes(iv2);

        String sampleText = "KTU Of Teknoloji Fakultesi - Kriptoloji Projesi AES-128 Testi (ğüşiöç)";
        byte[] plaintext = sampleText.getBytes(StandardCharsets.UTF_8);

        byte[] manualCipher1 = manualAes.encrypt(plaintext, key, iv1);
        byte[] standardCipher1 = standardAes.encrypt(plaintext, key, iv1);
        byte[] manualCipher2 = manualAes.encrypt(plaintext, key, iv2);

        System.out.println("A) PKCS#7 Padding Etkisi:");
        System.out.println("   - Ham veri boyutu             : " + plaintext.length + " byte");
        System.out.println("   - Şifreli veri boyutu         : " + manualCipher1.length + " byte (16'nın katına tamamlandı)");
        System.out.println("   - JCA Kütüphanesiyle Eşleşme : " + (Arrays.equals(manualCipher1, standardCipher1) ? "EVET (Byte-Byte Birebir Aynı)" : "HAYIR"));

        System.out.println("\nB) Rastgele IV (Initialization Vector) Etkisi:");
        System.out.println("   - IV-1 ile şifreli ilk blok   : " + bytesToHex(Arrays.copyOf(manualCipher1, 16)));
        System.out.println("   - IV-2 ile şifreli ilk blok   : " + bytesToHex(Arrays.copyOf(manualCipher2, 16)));

        byte[] repeatingBlocks = "BLOK_AYNI_VERI__BLOK_AYNI_VERI__".getBytes(StandardCharsets.UTF_8);
        Cipher ecbCipher = Cipher.getInstance("AES/ECB/NoPadding");
        ecbCipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        byte[] ecbOut = ecbCipher.doFinal(repeatingBlocks);
        byte[] cbcOut = manualAes.encrypt(repeatingBlocks, key, iv1);

        System.out.println("\nC) Çalışma Modu Farkı (İki Özdeş 16-Byte Blok İçin):");
        System.out.println("   - ECB Blok 1 vs Blok 2        : " + bytesToHex(Arrays.copyOfRange(ecbOut, 0, 16)) + " == " + bytesToHex(Arrays.copyOfRange(ecbOut, 16, 32)) + " (AYNI - Güvensiz)");
        System.out.println("   - CBC Blok 1 vs Blok 2        : " + bytesToHex(Arrays.copyOfRange(cbcOut, 0, 16)) + " != " + bytesToHex(Arrays.copyOfRange(cbcOut, 16, 32)) + " (FARKLI - Güvenli)");

        System.out.println("\n===================================================================================");
        System.out.println("3. ÇOK BOYUTLU PERFORMANS VE DOĞRULAMA TABLOSU (10 ÖLÇÜM ORTALAMASI)");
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
            byte[] c = manualAes.encrypt(warmupData, key, iv1);
            manualAes.decrypt(c, key, iv1);
            standardAes.encrypt(warmupData, key, iv1);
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
                lastManCipher = manualAes.encrypt(data, key, iv1);
                long t2 = System.nanoTime();
                lastManPlain = manualAes.decrypt(lastManCipher, key, iv1);
                long t3 = System.nanoTime();
                lastJcaCipher = standardAes.encrypt(data, key, iv1);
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