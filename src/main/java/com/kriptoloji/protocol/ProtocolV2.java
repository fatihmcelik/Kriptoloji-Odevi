package com.kriptoloji.protocol;

import com.kriptoloji.crypto.AesEngine;
import com.kriptoloji.crypto.KeyDerivationService;
import com.kriptoloji.crypto.PqcSignatureService;
import com.kriptoloji.crypto.SecurePacketHelper;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public final class ProtocolV2 {

    public static final int DEFAULT_PORT = 5000;
    public static final int CHUNK_SIZE = 64 * 1024;
    public static final int MAX_FRAME_SIZE = 2 * 1024 * 1024;
    public static final long MAX_PDF_SIZE = 50L * 1024 * 1024;

    public static final byte TYPE_HANDSHAKE = 0;
    public static final byte TYPE_TEXT = 1;
    public static final byte TYPE_PDF_START = 2;
    public static final byte TYPE_PDF_CHUNK = 3;
    public static final byte TYPE_PDF_END = 4;
    public static final byte TYPE_ACK = 5;

    public static final byte DIR_C2S = SecurePacketHelper.DIR_C2S;
    public static final byte DIR_S2C = SecurePacketHelper.DIR_S2C;

    public static final byte ACK_OK = 1;
    public static final byte ACK_NO_RECIPIENT = 2;
    public static final byte ACK_ERROR = 3;

    private static final int HMAC_SHA256_LENGTH = 32;

    private ProtocolV2() {}

    public static class PacketIntegrityException extends SecurityException {
        public PacketIntegrityException(String message) {
            super(message);
        }
    }

    public static class ReplayException extends SecurityException {
        public ReplayException(String message) {
            super(message);
        }
    }

    public static final class Frame {
        public final byte type;
        public final long seqNo;
        public final byte direction;
        public final byte[] plainBody;
        public final byte[] wireBody;
        public final int macLength;

        public Frame(byte type, long seqNo, byte direction, byte[] plainBody, byte[] wireBody, int macLength) {
            this.type = type;
            this.seqNo = seqNo;
            this.direction = direction;
            this.plainBody = plainBody;
            this.wireBody = wireBody;
            this.macLength = macLength;
        }
    }

    public static byte[] writeFrame(
            DataOutputStream out,
            byte type,
            long seqNo,
            byte direction,
            byte[] plainBody,
            boolean secureMode,
            AesEngine encryptEngine,
            KeyDerivationService.SessionKeys sessionKeys,
            boolean tamperOneBit) throws Exception {

        byte[] wireBody;
        if (secureMode) {
            if (sessionKeys == null) {
                throw new IllegalStateException("Guvenli modda oturum anahtarlari (SessionKeys) bos olamaz.");
            }
            byte[] encKey = selectEncKey(sessionKeys, direction);
            byte[] macKey = selectMacKey(sessionKeys, direction);
            wireBody = SecurePacketHelper.pack(
                    encryptEngine, type, seqNo, direction, plainBody, encKey, macKey);
            if (tamperOneBit) {
                wireBody = SecurePacketHelper.tamperOneBit(wireBody);
            }
        } else {
            wireBody = plainBody;
            if (tamperOneBit && wireBody.length > 0) {
                wireBody = wireBody.clone();
                wireBody[wireBody.length - 1] ^= 0x01;
            }
        }

        out.writeByte(type);
        out.writeLong(seqNo);
        out.writeByte(direction);
        writeBytes(out, wireBody);
        out.flush();
        return wireBody;
    }

    public static Frame readFrame(
            DataInputStream in,
            byte expectedDirection,
            long lastAcceptedSeq,
            boolean secureMode,
            AesEngine decryptEngine,
            KeyDerivationService.SessionKeys sessionKeys) throws Exception {

        byte type = in.readByte();
        long seqNo = in.readLong();
        byte direction = in.readByte();
        byte[] wireBody = readBytes(in);

        if (direction != expectedDirection) {
            throw new PacketIntegrityException("Yon uyusmazligi tespit edildi.");
        }
        if (seqNo <= lastAcceptedSeq) {
            throw new ReplayException("Tekrarlanan veya eski sira numarasi reddedildi (seq=" + seqNo + ").");
        }

        byte[] plainBody;
        int macLength = 0;
        if (secureMode) {
            if (sessionKeys == null) {
                throw new IllegalStateException("Guvenli modda oturum anahtarlari (SessionKeys) bos olamaz.");
            }
            byte[] encKey = selectEncKey(sessionKeys, expectedDirection);
            byte[] macKey = selectMacKey(sessionKeys, expectedDirection);
            try {
                plainBody = SecurePacketHelper.unpack(
                        decryptEngine, wireBody, type, seqNo, expectedDirection, encKey, macKey);
                macLength = HMAC_SHA256_LENGTH;
            } catch (SecurityException e) {
                throw new PacketIntegrityException(e.getMessage());
            }
        } else {
            plainBody = wireBody;
        }

        return new Frame(type, seqNo, direction, plainBody, wireBody, macLength);
    }

   
    public static byte[] writeFrame(
            DataOutputStream out,
            byte type,
            long seqNo,
            byte direction,
            byte[] plainBody,
            boolean secureMode,
            AesEngine encryptEngine,
            byte[] sharedSecret,
            boolean tamperOneBit) throws Exception {

        KeyDerivationService.SessionKeys keys =
                secureMode ? KeyDerivationService.deriveSessionKeys(sharedSecret) : null;
        return writeFrame(out, type, seqNo, direction, plainBody, secureMode, encryptEngine, keys, tamperOneBit);
    }

    
     
     
    public static Frame readFrame(
            DataInputStream in,
            byte expectedDirection,
            long lastAcceptedSeq,
            boolean secureMode,
            AesEngine decryptEngine,
            byte[] sharedSecret) throws Exception {

        KeyDerivationService.SessionKeys keys =
                secureMode ? KeyDerivationService.deriveSessionKeys(sharedSecret) : null;
        return readFrame(in, expectedDirection, lastAcceptedSeq, secureMode, decryptEngine, keys);
    }

    private static byte[] selectEncKey(KeyDerivationService.SessionKeys keys, byte direction) {
        if (direction == DIR_C2S) return keys.c2sEnc;
        if (direction == DIR_S2C) return keys.s2cEnc;
        throw new PacketIntegrityException("Gecersiz yon kodu: " + direction);
    }

    private static byte[] selectMacKey(KeyDerivationService.SessionKeys keys, byte direction) {
        if (direction == DIR_C2S) return keys.c2sMac;
        if (direction == DIR_S2C) return keys.s2cMac;
        throw new PacketIntegrityException("Gecersiz yon kodu: " + direction);
    }

    public static byte[] signHandshakePublicKey(byte[] serverPublicBytes) {
        return PqcSignatureService.sign(serverPublicBytes);
    }

    public static boolean verifyHandshakePublicKey(byte[] serverPublicBytes, byte[] signatureBytes) {
        return PqcSignatureService.verify(serverPublicBytes, signatureBytes);
    }

    public static void writeBytes(DataOutputStream out, byte[] data) throws IOException {
        out.writeInt(data.length);
        if (data.length > 0) {
            out.write(data);
        }
    }

    public static byte[] readBytes(DataInputStream in) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > MAX_FRAME_SIZE) {
            throw new IOException("Gecersiz paket boyutu: " + len);
        }
        byte[] data = new byte[len];
        if (len > 0) {
            in.readFully(data);
        }
        return data;
    }

    public static void writeString(DataOutputStream out, String value) throws IOException {
        byte[] bytes = (value == null ? "" : value).getBytes(StandardCharsets.UTF_8);
        writeBytes(out, bytes);
    }

    public static String readString(DataInputStream in) throws IOException {
        return new String(readBytes(in), StandardCharsets.UTF_8);
    }

    public static byte[] encodeAck(byte refType, long refId, byte status, String message) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            dos.writeByte(refType);
            dos.writeLong(refId);
            dos.writeByte(status);
            writeString(dos, message);
        }
        return baos.toByteArray();
    }
}