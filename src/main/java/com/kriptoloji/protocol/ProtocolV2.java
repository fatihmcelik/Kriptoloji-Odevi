package com.kriptoloji.protocol;

import com.kriptoloji.crypto.AesEngine;
import com.kriptoloji.crypto.AesPacketHelper;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public final class ProtocolV2 {

    public static final int DEFAULT_PORT = 5000;
    public static final int CHUNK_SIZE = 64 * 1024; // 64 KB PDF parcasi
    public static final int MAX_FRAME_SIZE = 2 * 1024 * 1024; // 2 MB tek cerceve siniri
    public static final long MAX_PDF_SIZE = 50L * 1024 * 1024; // 50 MB PDF siniri

    // Paket Tipleri
    public static final byte TYPE_HANDSHAKE = 0;
    public static final byte TYPE_TEXT = 1;
    public static final byte TYPE_PDF_START = 2;
    public static final byte TYPE_PDF_CHUNK = 3;
    public static final byte TYPE_PDF_END = 4;
    public static final byte TYPE_ACK = 5;

    // Yon Sabitleri (Yansitma saldirisini engellemek icin)
    public static final byte DIR_C2S = 1;
    public static final byte DIR_S2C = 2;

    
    public static final byte ACK_OK = 1;
    public static final byte ACK_NO_RECIPIENT = 2;
    public static final byte ACK_ERROR = 3;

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
            byte[] sessionKey,
            boolean tamperOneBit) throws Exception {

        byte[] wireBody = secureMode
                ? protectBody(encryptEngine, sessionKey, type, seqNo, direction, plainBody)
                : plainBody;

        byte[] mac = secureMode
                ? computeMacHook(sessionKey, type, seqNo, direction, wireBody)
                : new byte[0];

        if (tamperOneBit && wireBody.length > 0) {
            wireBody = wireBody.clone();
            wireBody[wireBody.length - 1] ^= 0x01;
        }

        out.writeByte(type);
        out.writeLong(seqNo);
        out.writeByte(direction);
        writeBytes(out, wireBody);
        writeBytes(out, mac);
        out.flush();
        return wireBody;
    }

    public static Frame readFrame(
            DataInputStream in,
            byte expectedDirection,
            long lastAcceptedSeq,
            boolean secureMode,
            AesEngine decryptEngine,
            byte[] sessionKey) throws Exception {

        byte type = in.readByte();
        long seqNo = in.readLong();
        byte direction = in.readByte();
        byte[] wireBody = readBytes(in);
        byte[] mac = readBytes(in);

        if (direction != expectedDirection) {
            throw new PacketIntegrityException("Yon uyusmazligi tespit edildi.");
        }
        if (seqNo <= lastAcceptedSeq) {
            throw new ReplayException("Tekrarlanan veya eski sira numarasi reddedildi (seq=" + seqNo + ").");
        }

        byte[] plainBody;
        if (secureMode) {
            verifyMacHook(sessionKey, type, seqNo, direction, wireBody, mac);
            plainBody = unprotectBody(decryptEngine, sessionKey, wireBody);
        } else {
            plainBody = wireBody;
        }

        return new Frame(type, seqNo, direction, plainBody, wireBody, mac.length);
    }


    private static byte[] protectBody(
            AesEngine engine, byte[] sessionKey, byte type, long seqNo, byte direction, byte[] plainBody)
            throws Exception {
        return AesPacketHelper.encryptWithIv(engine, plainBody, sessionKey);
    }

    private static byte[] unprotectBody(AesEngine engine, byte[] sessionKey, byte[] wireBody) {
        try {
            return AesPacketHelper.decryptWithIv(engine, wireBody, sessionKey);
        } catch (Exception e) {
            
            throw new PacketIntegrityException("Paket butunlugu veya sifre cozme dogrulanamadi.");
        }
    }

    private static byte[] computeMacHook(
            byte[] sessionKey, byte type, long seqNo, byte direction, byte[] wireBody) {
       
        return new byte[0];
    }

    private static void verifyMacHook(
            byte[] sessionKey, byte type, long seqNo, byte direction, byte[] wireBody, byte[] mac) {
        
    }

    

    public static byte[] signHandshakePublicKey(byte[] serverPublicBytes) {
       
        return new byte[0];
    }

    public static boolean verifyHandshakePublicKey(byte[] serverPublicBytes, byte[] signatureBytes) {

        return true;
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