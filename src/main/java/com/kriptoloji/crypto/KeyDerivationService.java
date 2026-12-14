package com.kriptoloji.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * RFC 5869 HKDF-SHA256 kullanarak ortak sırdan yön bazlı şifreleme ve MAC anahtarları türetir.
 * Yansıtma saldırılarını (reflection attack) önlemek için C2S ve S2C anahtarları tamamen ayrılmıştır.
 */
public class KeyDerivationService {

    private static final String HMAC_ALGO = "HmacSHA256";
    private static final byte[] PROTOCOL_SALT = "KTU-KRIPTOLOJI-V2-HKDF-SALT".getBytes(StandardCharsets.UTF_8);

    public static class SessionKeys {
        public final byte[] c2sEnc; // 16 byte (Client -> Server AES-128)
        public final byte[] c2sMac; // 32 byte (Client -> Server HMAC-SHA256)
        public final byte[] s2cEnc; // 16 byte (Server -> Client AES-128)
        public final byte[] s2cMac; // 32 byte (Server -> Client HMAC-SHA256)

        public SessionKeys(byte[] c2sEnc, byte[] c2sMac, byte[] s2cEnc, byte[] s2cMac) {
            this.c2sEnc = c2sEnc;
            this.c2sMac = c2sMac;
            this.s2cEnc = s2cEnc;
            this.s2cMac = s2cMac;
        }
    }

    /**
     * El sıkışmadan elde edilen ortak sırdan (IKM) 4 yönlü oturum anahtarını türetir.
     */
    public static SessionKeys deriveSessionKeys(byte[] sharedSecret) throws Exception {
        if (sharedSecret == null || sharedSecret.length == 0) {
            throw new IllegalArgumentException("Ortak sır (sharedSecret) boş olamaz.");
        }

        // 1. HKDF-Extract: Ham sırdan 32 byte'lık sözde rastgele anahtar (PRK) çıkar
        byte[] prk = hkdfExtract(PROTOCOL_SALT, sharedSecret);

        // 2. HKDF-Expand: Her yön ve amaç için etiketli (info) bağımsız anahtarlar üret
        byte[] c2sEnc = hkdfExpand(prk, "C2S_ENC_AES128".getBytes(StandardCharsets.UTF_8), 16);
        byte[] c2sMac = hkdfExpand(prk, "C2S_MAC_SHA256".getBytes(StandardCharsets.UTF_8), 32);
        byte[] s2cEnc = hkdfExpand(prk, "S2C_ENC_AES128".getBytes(StandardCharsets.UTF_8), 16);
        byte[] s2cMac = hkdfExpand(prk, "S2C_MAC_SHA256".getBytes(StandardCharsets.UTF_8), 32);

        return new SessionKeys(c2sEnc, c2sMac, s2cEnc, s2cMac);
    }

    private static byte[] hkdfExtract(byte[] salt, byte[] ikm) throws Exception {
        Mac mac = Mac.getInstance(HMAC_ALGO);
        mac.init(new SecretKeySpec(salt, HMAC_ALGO));
        return mac.doFinal(ikm);
    }

    private static byte[] hkdfExpand(byte[] prk, byte[] info, int length) throws Exception {
        Mac mac = Mac.getInstance(HMAC_ALGO);
        mac.init(new SecretKeySpec(prk, HMAC_ALGO));

        byte[] result = new byte[length];
        byte[] t = new byte[0];
        int offset = 0;
        byte counter = 1;

        while (offset < length) {
            mac.reset();
            mac.update(t);
            mac.update(info);
            mac.update(counter);
            t = mac.doFinal();

            int copyLen = Math.min(t.length, length - offset);
            System.arraycopy(t, 0, result, offset, copyLen);
            offset += copyLen;
            counter++;
        }

        Arrays.fill(t, (byte) 0);
        return result;
    }
}