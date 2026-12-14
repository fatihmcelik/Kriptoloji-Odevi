package com.kriptoloji.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Protokol V2 Güvenli Paket Katmanı (Encrypt-then-MAC + Sequence Number Replay Koruması).
 * Paket Formatı: [packetType (1B)] + [seqNum (8B)] + [direction (1B)] + [IV (16B)] + [ciphertext (NB)] + [HMAC-SHA256 (32B)]
 */
public class SecurePacketHelper {

    public static final byte DIR_C2S = 0x01; // Client -> Server
    public static final byte DIR_S2C = 0x02; // Server -> Client

    private static final int IV_LENGTH = 16;
    private static final int MAC_LENGTH = 32;
    private static final int HEADER_LENGTH = 1 + 8 + 1 + IV_LENGTH; // 26 byte
    private static final String HMAC_ALGO = "HmacSHA256";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    /**
     * Veriyi AES-128 ile şifreler ve üst verilerle (tip, sıra no, yön, IV) birlikte HMAC-SHA256 imzası ekler.
     */
    public static byte[] pack(
            AesEngine engine,
            byte packetType,
            long sequenceNumber,
            byte direction,
            byte[] plaintext,
            byte[] encKey,
            byte[] macKey) throws Exception {

        byte[] iv = new byte[IV_LENGTH];
        SECURE_RANDOM.nextBytes(iv);

        byte[] ciphertext = engine.encrypt(plaintext, encKey, iv);

        // Başlık + Şifreli Veri alanı (MAC hesaplanacak bölge)
        int signedDataLen = HEADER_LENGTH + ciphertext.length;
        ByteBuffer buffer = ByteBuffer.allocate(signedDataLen + MAC_LENGTH);
        buffer.put(packetType);
        buffer.putLong(sequenceNumber);
        buffer.put(direction);
        buffer.put(iv);
        buffer.put(ciphertext);

        byte[] signedRegion = Arrays.copyOfRange(buffer.array(), 0, signedDataLen);
        byte[] tag = computeHmac(macKey, signedRegion);

        buffer.put(tag);
        return buffer.array();
    }

    /**
     * Gelen paketin önce yönünü, sıra numarasını ve HMAC-SHA256 etiketini sabit zamanlı doğrular;
     * doğrulama geçerse AES-128 ile şifresini çözer. Padding detaylarını dışarı sızdırmaz.
     */
    public static byte[] unpack(
            AesEngine engine,
            byte[] packet,
            byte expectedPacketType,
            long expectedSequenceNumber,
            byte expectedDirection,
            byte[] encKey,
            byte[] macKey) throws Exception {

        if (packet == null || packet.length <= HEADER_LENGTH + MAC_LENGTH) {
            throw new SecurityException("Paket doğrulama başarısız: Geçersiz paket formatı.");
        }

        int signedDataLen = packet.length - MAC_LENGTH;
        byte[] signedRegion = Arrays.copyOfRange(packet, 0, signedDataLen);
        byte[] receivedTag = Arrays.copyOfRange(packet, signedDataLen, packet.length);

        // 1. Sabit zamanlı HMAC-SHA256 doğrulaması (Timing Attack koruması)
        byte[] computedTag = computeHmac(macKey, signedRegion);
        if (!MessageDigest.isEqual(computedTag, receivedTag)) {
            throw new SecurityException("Paket doğrulama başarısız: Bütünlük (HMAC) hatası veya paket kurcalanmış.");
        }

        // 2. Üst veri (Header) ve Replay (Sıra Numarası) kontrolü
        ByteBuffer buffer = ByteBuffer.wrap(signedRegion);
        byte packetType = buffer.get();
        long seqNum = buffer.getLong();
        byte direction = buffer.get();

        if (packetType != expectedPacketType) {
            throw new SecurityException("Paket doğrulama başarısız: Beklenmeyen paket tipi.");
        }
        if (direction != expectedDirection) {
            throw new SecurityException("Paket doğrulama başarısız: Geçersiz yön (Reflection şüphesi).");
        }
        if (seqNum != expectedSequenceNumber) {
            throw new SecurityException("Paket doğrulama başarısız: Replay veya sıra dışı paket (Beklenen: "
                    + expectedSequenceNumber + ", Gelen: " + seqNum + ").");
        }

        // 3. IV ve şifreli veriyi ayırıp AES ile çöz (Padding Oracle detayını gizle)
        byte[] iv = new byte[IV_LENGTH];
        buffer.get(iv);

        byte[] ciphertext = new byte[signedDataLen - HEADER_LENGTH];
        buffer.get(ciphertext);

        try {
            return engine.decrypt(ciphertext, encKey, iv);
        } catch (Exception e) {
            throw new SecurityException("Paket doğrulama başarısız: Deşifreleme hatası.");
        }
    }

    /**
     * Canlı demo için ağa gidecek paketin şifreli gövdesindeki tek bir biti (1-bit) ters çevirir.
     */
    public static byte[] tamperOneBit(byte[] packet) {
        if (packet == null || packet.length <= HEADER_LENGTH + MAC_LENGTH) {
            throw new IllegalArgumentException("Kurcalanacak geçerli bir şifreli paket bulunamadı.");
        }
        byte[] tampered = Arrays.copyOf(packet, packet.length);
        // Header'dan hemen sonraki ilk ciphertext byte'ının en düşük anlamlı bitini ters çevir
        tampered[HEADER_LENGTH] ^= 0x01;
        return tampered;
    }

    private static byte[] computeHmac(byte[] macKey, byte[] data) throws Exception {
        Mac mac = Mac.getInstance(HMAC_ALGO);
        mac.init(new SecretKeySpec(macKey, HMAC_ALGO));
        return mac.doFinal(data);
    }
}