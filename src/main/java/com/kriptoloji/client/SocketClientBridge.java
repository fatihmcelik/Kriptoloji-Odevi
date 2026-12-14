package com.kriptoloji.client;

import com.kriptoloji.crypto.AesEngine;
import com.kriptoloji.crypto.KeyDerivationService;
import com.kriptoloji.crypto.KeyExchangeAlgorithm;
import com.kriptoloji.crypto.KeyExchangeService;
import com.kriptoloji.crypto.ManualAesEngine;
import com.kriptoloji.protocol.ProtocolV2;
import com.kriptoloji.ui.ClientUI;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import java.util.function.Supplier;

public class SocketClientBridge implements ClientUI.ClientNetworkBridge {

    private final ClientUI ui;
    private final Object writeLock = new Object();
    private final AtomicLong sendSeq = new AtomicLong(0);
    private final AtomicLong nextMsgId = new AtomicLong(0);
    private final AtomicInteger nextFileId = new AtomicInteger(0);
    private final AtomicBoolean tamperNextPacket = new AtomicBoolean(false);
    private final Map<Integer, IncomingPdfState> incomingPdfs = new HashMap<>();

    private Supplier<AesEngine> aesEngineFactory = ManualAesEngine::new;
    private BiConsumer<Integer, String> progressListener;
    private volatile boolean pqcSignatureEnabled = true;

    private Socket socket;
    private DataOutputStream out;
    private DataInputStream in;
    private AesEngine sendEngine;
    private AesEngine recvEngine;
    private KeyDerivationService.SessionKeys sessionKeys;
    private boolean secureMode;
    private String clientName;
    private long lastAcceptedRecvSeq = 0;

    public SocketClientBridge(ClientUI ui) {
        this.ui = ui;
    }

    public void setAesEngineFactory(Supplier<AesEngine> factory) {
        if (factory != null) {
            this.aesEngineFactory = factory;
        }
    }

    public void setProgressListener(BiConsumer<Integer, String> listener) {
        this.progressListener = listener;
    }

    public void setTamperNextPacket(boolean tamper) {
        this.tamperNextPacket.set(tamper);
    }

    public void setPqcSignatureEnabled(boolean enabled) {
        this.pqcSignatureEnabled = enabled;
    }

    public String getAssignedClientName() {
        return clientName;
    }

    private static final class IncomingPdfState {
        final String sender;
        final String safeFileName;
        final long totalSize;
        final int totalChunks;
        final Path tempPath;
        final OutputStream fileOut;
        int receivedChunks = 0;
        long receivedBytes = 0;

        IncomingPdfState(String sender, String safeFileName, long totalSize, int totalChunks, Path tempPath)
                throws IOException {
            this.sender = sender;
            this.safeFileName = safeFileName;
            this.totalSize = totalSize;
            this.totalChunks = totalChunks;
            this.tempPath = tempPath;
            this.fileOut = new BufferedOutputStream(Files.newOutputStream(tempPath));
        }

        void abort() {
            try { fileOut.close(); } catch (IOException ignored) {}
            try { Files.deleteIfExists(tempPath); } catch (IOException ignored) {}
        }
    }

    @Override
    public ClientUI.HandshakeMetrics connect(
            String host,
            int port,
            String clientName,
            boolean secureMode,
            KeyExchangeAlgorithm algorithm) throws Exception {

        String requestedName = (clientName == null || clientName.isBlank()) ? "Istemci" : clientName.trim();
        this.clientName = requestedName;
        this.secureMode = secureMode;
        this.sendSeq.set(0);
        this.lastAcceptedRecvSeq = 0;
        this.tamperNextPacket.set(false);

        socket = new Socket(host, port);
        out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
        in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));

        double handshakeMs = 0.0;
        int totalHandshakeBytes = 0;
        String keyHex = "Yok (Açık Metin)";

        synchronized (writeLock) {
            ProtocolV2.writeString(out, requestedName);
            out.writeBoolean(secureMode);
            out.writeBoolean(false);

            if (secureMode) {
                long hsStart = System.nanoTime();
                ProtocolV2.writeString(out, algorithm.name());
                out.flush();

                double serverKeyGenMs = in.readDouble();
                byte[] serverPublicBytes = ProtocolV2.readBytes(in);
                byte[] serverSignatureBytes = ProtocolV2.readBytes(in);

                if (pqcSignatureEnabled) {
                    if (!ProtocolV2.verifyHandshakePublicKey(serverPublicBytes, serverSignatureBytes)) {
                        disconnect();
                        throw new SecurityException("Sunucu PQC dijital imzasi dogrulanamadi (MITM suphesi)!");
                    }
                }

                KeyExchangeService keyExchangeService = new KeyExchangeService();
                KeyExchangeService.SenderResponse response =
                        keyExchangeService.processSender(algorithm, serverPublicBytes);
                this.sessionKeys = KeyDerivationService.deriveSessionKeys(response.aesKey);

                ProtocolV2.writeBytes(out, response.payloadBytes);
                out.flush();

                this.sendEngine = aesEngineFactory.get();
                this.recvEngine = aesEngineFactory.get();

                ProtocolV2.Frame ackFrame = ProtocolV2.readFrame(
                        in, ProtocolV2.DIR_S2C, lastAcceptedRecvSeq, true, recvEngine, sessionKeys);
                lastAcceptedRecvSeq = ackFrame.seqNo;
                processHandshakeAck(ackFrame, requestedName);

                handshakeMs = (System.nanoTime() - hsStart) / 1_000_000.0;
                int sigUsedBytes = pqcSignatureEnabled ? serverSignatureBytes.length : 0;
                totalHandshakeBytes = serverPublicBytes.length + response.payloadBytes.length + sigUsedBytes;
                keyHex = HexFormat.of().withUpperCase().formatHex(response.aesKey);

                String sigInfo = pqcSignatureEnabled
                        ? "Dilithium3 Imza: " + serverSignatureBytes.length + " B (Dogrulandi)"
                        : "PQC Imza: Devre Disi";

                ui.appendPacketLog(String.format(
                        Locale.US,
                        "ACK [HANDSHAKE ✓] -> Sunucu Uretim: %.2f ms | Ag El Sikisma: %.2f ms | %s | HKDF 4-Anahtar + HMAC-SHA256 Aktif",
                        serverKeyGenMs, handshakeMs, sigInfo));
                ui.updateAckStatus(true, "El sıkışma onaylandı (" + this.clientName + ")");
            } else {
                out.flush();
                this.sessionKeys = null;
                this.sendEngine = null;
                this.recvEngine = null;

                ProtocolV2.Frame ackFrame = ProtocolV2.readFrame(
                        in, ProtocolV2.DIR_S2C, lastAcceptedRecvSeq, false, null, sessionKeys);
                lastAcceptedRecvSeq = ackFrame.seqNo;
                processHandshakeAck(ackFrame, requestedName);
                ui.appendPacketLog("ACK [HANDSHAKE ✓] -> Guvensiz oturum sunucu tarafindan onaylandi.");
                ui.updateAckStatus(true, "Güvensiz oturum onaylandı (" + this.clientName + ")");
            }
        }

        startIncomingListener();
        return new ClientUI.HandshakeMetrics(keyHex, handshakeMs, totalHandshakeBytes);
    }

    private void processHandshakeAck(ProtocolV2.Frame ackFrame, String requestedName) throws IOException {
        if (ackFrame.type != ProtocolV2.TYPE_ACK) {
            throw new IOException("El sikisma ACK paketi beklenirken farkli paket geldi.");
        }
        try (DataInputStream dis = new DataInputStream(new ByteArrayInputStream(ackFrame.plainBody))) {
            dis.readByte();
            dis.readLong();
            byte status = dis.readByte();
            String assignedName = ProtocolV2.readString(dis);
            if (status != ProtocolV2.ACK_OK) {
                throw new IOException("Sunucu baglantiyi reddetti: " + assignedName);
            }
            this.clientName = assignedName;
            if (!assignedName.equals(requestedName)) {
                ui.appendIncomingMessage("Sistem", "Ayni isimde istemci oldugu icin adiniz [" + assignedName + "] yapildi.");
            }
        }
    }

    @Override
    public void sendMessage(String message) throws Exception {
        if (message == null || message.isBlank()) {
            return;
        }
        long msgId = nextMsgId.incrementAndGet();
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            dos.writeLong(msgId);
            ProtocolV2.writeString(dos, message);
        }

        boolean tamper = tamperNextPacket.getAndSet(false);
        byte[] wireBody;
        long seq;
        synchronized (writeLock) {
            seq = sendSeq.incrementAndGet();
            wireBody = ProtocolV2.writeFrame(
                    out, ProtocolV2.TYPE_TEXT, seq, ProtocolV2.DIR_C2S,
                    baos.toByteArray(), secureMode, sendEngine, sessionKeys, tamper);
        }

        if (tamper) {
            ui.appendPacketLog("TX [1-BIT KURCALAMA TESTI] seq=" + seq + " -> Bozulmus AES+HMAC paketi gonderildi (" + wireBody.length + " B)");
        } else if (secureMode) {
            ui.appendPacketLog("TX [AES-128 + HMAC-SHA256 METIN] seq=" + seq + " | Boyut: " + wireBody.length
                    + " B | Hex: " + formatCipherPreview(wireBody));
        } else {
            ui.appendPacketLog("TX [DUZ METIN] seq=" + seq + " | Veri: " + message);
        }
    }

    @Override
    public void sendPdf(File pdfFile, byte[] fileBytes) throws Exception {
        if (fileBytes == null || fileBytes.length == 0) {
            throw new IllegalArgumentException("Bos PDF dosyasi gonderilemez.");
        }
        if (fileBytes.length > ProtocolV2.MAX_PDF_SIZE) {
            throw new IllegalArgumentException("PDF boyutu 50 MB sinirini asiyor.");
        }
        if (!pdfFile.getName().toLowerCase(Locale.ROOT).endsWith(".pdf")) {
            throw new IllegalArgumentException("Yalnizca .pdf uzantili dosyalar desteklenir.");
        }

        int fileId = nextFileId.incrementAndGet();
        int totalChunks = (int) ((fileBytes.length + ProtocolV2.CHUNK_SIZE - 1L) / ProtocolV2.CHUNK_SIZE);
        boolean tamperFirstChunk = tamperNextPacket.getAndSet(false);

        notifyProgress(0, "PDF gönderiliyor: " + pdfFile.getName());

        ByteArrayOutputStream startBaos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(startBaos)) {
            dos.writeInt(fileId);
            ProtocolV2.writeString(dos, pdfFile.getName());
            dos.writeLong(fileBytes.length);
            dos.writeInt(totalChunks);
        }
        synchronized (writeLock) {
            long seq = sendSeq.incrementAndGet();
            ProtocolV2.writeFrame(
                    out, ProtocolV2.TYPE_PDF_START, seq, ProtocolV2.DIR_C2S,
                    startBaos.toByteArray(), secureMode, sendEngine, sessionKeys, false);
        }

        byte[] firstChunkWirePreview = null;
        long totalWireBytes = 0;
        for (int i = 0; i < totalChunks; i++) {
            int offset = i * ProtocolV2.CHUNK_SIZE;
            int len = Math.min(ProtocolV2.CHUNK_SIZE, fileBytes.length - offset);
            byte[] slice = Arrays.copyOfRange(fileBytes, offset, offset + len);

            ByteArrayOutputStream chunkBaos = new ByteArrayOutputStream();
            try (DataOutputStream dos = new DataOutputStream(chunkBaos)) {
                dos.writeInt(fileId);
                dos.writeInt(i);
                ProtocolV2.writeBytes(dos, slice);
            }

            boolean tamperNow = (i == 0 && tamperFirstChunk);
            byte[] wire;
            synchronized (writeLock) {
                long seq = sendSeq.incrementAndGet();
                wire = ProtocolV2.writeFrame(
                        out, ProtocolV2.TYPE_PDF_CHUNK, seq, ProtocolV2.DIR_C2S,
                        chunkBaos.toByteArray(), secureMode, sendEngine, sessionKeys, tamperNow);
            }
            totalWireBytes += wire.length;
            if (i == 0) {
                firstChunkWirePreview = wire;
            }
            int pct = (int) (((i + 1) * 100L) / totalChunks);
            notifyProgress(pct, "PDF parça " + (i + 1) + "/" + totalChunks + " (%" + pct + ")");
        }

        ByteArrayOutputStream endBaos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(endBaos)) {
            dos.writeInt(fileId);
            dos.writeInt(totalChunks);
        }
        synchronized (writeLock) {
            long seq = sendSeq.incrementAndGet();
            ProtocolV2.writeFrame(
                    out, ProtocolV2.TYPE_PDF_END, seq, ProtocolV2.DIR_C2S,
                    endBaos.toByteArray(), secureMode, sendEngine, sessionKeys, false);
        }

        notifyProgress(100, "PDF aktarımı tamamlandı (%100)");

        if (secureMode) {
            ui.appendPacketLog("TX [AES-128 + HMAC PARCALI PDF] -> " + pdfFile.getName()
                    + " | " + totalChunks + "x64KB | Ham: " + fileBytes.length + " B -> Paket: " + totalWireBytes
                    + " B | Ilk Parca Hex: " + formatCipherPreview(firstChunkWirePreview));
        } else {
            ui.appendPacketLog("TX [ACIK PARCALI PDF] -> " + pdfFile.getName()
                    + " (" + fileBytes.length + " B, " + totalChunks + " parca)");
        }
    }

    @Override
    public void disconnect() {
        try {
            if (socket != null && !socket.isClosed()) {
                socket.close();
            }
        } catch (IOException ignored) {
        }
    }

    private void startIncomingListener() {
        Thread listener = new Thread(() -> {
            try {
                while (socket != null && !socket.isClosed()) {
                    ProtocolV2.Frame frame;
                    try {
                        frame = ProtocolV2.readFrame(
                                in, ProtocolV2.DIR_S2C, lastAcceptedRecvSeq, secureMode, recvEngine, sessionKeys);
                        lastAcceptedRecvSeq = frame.seqNo;
                    } catch (ProtocolV2.ReplayException | ProtocolV2.PacketIntegrityException secEx) {
                        ui.appendPacketLog("GUVENLIK UYARISI -> " + secEx.getMessage());
                        ui.updateAckStatus(false, secEx.getMessage());
                        continue;
                    }

                    handleIncomingFrame(frame);
                }
            } catch (Exception e) {
                for (IncomingPdfState st : incomingPdfs.values()) {
                    st.abort();
                }
                incomingPdfs.clear();
                ui.onRemoteDisconnected();
            }
        });
        listener.setDaemon(true);
        listener.start();
    }

    private void handleIncomingFrame(ProtocolV2.Frame frame) throws IOException {
        try (DataInputStream bodyIn = new DataInputStream(new ByteArrayInputStream(frame.plainBody))) {
            switch (frame.type) {
                case ProtocolV2.TYPE_TEXT -> {
                    String sender = ProtocolV2.readString(bodyIn);
                    bodyIn.readLong();
                    String msg = ProtocolV2.readString(bodyIn);

                    ui.appendIncomingMessage(sender, msg);
                    if (secureMode) {
                        ui.appendPacketLog("RX [AES-128 + HMAC ✓ METIN] seq=" + frame.seqNo + " (" + sender + ") -> "
                                + frame.wireBody.length + " B | Hex: " + formatCipherPreview(frame.wireBody));
                    } else {
                        ui.appendPacketLog("RX [DUZ METIN] seq=" + frame.seqNo + " (" + sender + ") -> " + msg);
                    }
                }

                case ProtocolV2.TYPE_PDF_START -> {
                    String sender = ProtocolV2.readString(bodyIn);
                    int fileId = bodyIn.readInt();
                    String origFileName = ProtocolV2.readString(bodyIn);
                    long totalSize = bodyIn.readLong();
                    int totalChunks = bodyIn.readInt();

                    String safeFileName = Paths.get(origFileName).getFileName().toString();
                    Path outDir = Paths.get("received_" + clientName);
                    Files.createDirectories(outDir);
                    Path tempPath = outDir.resolve("tmp_" + fileId + "_" + safeFileName + ".part");

                    IncomingPdfState old = incomingPdfs.put(
                            fileId, new IncomingPdfState(sender, safeFileName, totalSize, totalChunks, tempPath));
                    if (old != null) {
                        old.abort();
                    }
                    notifyProgress(0, "PDF alınıyor: " + safeFileName);
                }

                case ProtocolV2.TYPE_PDF_CHUNK -> {
                    int fileId = bodyIn.readInt();
                    int chunkIndex = bodyIn.readInt();
                    byte[] chunk = ProtocolV2.readBytes(bodyIn);

                    IncomingPdfState st = incomingPdfs.get(fileId);
                    if (st == null || chunkIndex != st.receivedChunks) {
                        if (st != null) {
                            st.abort();
                            incomingPdfs.remove(fileId);
                        }
                        ui.appendPacketLog("RX [PDF HATA] Bozuk veya sirasiz parca alindi.");
                        return;
                    }
                    st.fileOut.write(chunk);
                    st.receivedChunks++;
                    st.receivedBytes += chunk.length;
                    int pct = (int) ((st.receivedChunks * 100L) / Math.max(1, st.totalChunks));
                    notifyProgress(pct, "Alınıyor: " + st.safeFileName + " (" + st.receivedChunks + "/" + st.totalChunks + ")");
                }

                case ProtocolV2.TYPE_PDF_END -> {
                    int fileId = bodyIn.readInt();
                    int expectedChunks = bodyIn.readInt();

                    IncomingPdfState st = incomingPdfs.remove(fileId);
                    if (st == null || st.receivedChunks != expectedChunks || st.receivedBytes != st.totalSize) {
                        if (st != null) st.abort();
                        ui.appendPacketLog("RX [PDF HATA] Eksik parca nedeniyle PDF iptal edildi.");
                        return;
                    }

                    st.fileOut.flush();
                    st.fileOut.close();
                    Path finalPath = st.tempPath.getParent().resolve(st.safeFileName);
                    Files.move(st.tempPath, finalPath, StandardCopyOption.REPLACE_EXISTING);

                    notifyProgress(100, "PDF kaydedildi: " + st.safeFileName);
                    ui.appendIncomingMessage(st.sender + " [PDF]",
                            st.safeFileName + " (" + st.totalSize + " byte, " + st.totalChunks
                                    + " parca) -> Kaydedildi: " + finalPath.toAbsolutePath());
                    ui.appendPacketLog("RX [" + (secureMode ? "AES-128 + HMAC ✓ PARCALI PDF" : "ACIK PARCALI PDF")
                            + "] (" + st.sender + ") -> " + st.safeFileName + " (" + st.totalSize + " B)");
                }

                case ProtocolV2.TYPE_ACK -> {
                    byte refType = bodyIn.readByte();
                    long refId = bodyIn.readLong();
                    byte status = bodyIn.readByte();
                    String detail = ProtocolV2.readString(bodyIn);

                    if (status == ProtocolV2.ACK_OK) {
                        ui.appendPacketLog("ACK [✓] (tip=" + refType + ", id=" + refId + ") -> " + detail);
                        ui.updateAckStatus(true, detail);
                    } else if (status == ProtocolV2.ACK_NO_RECIPIENT) {
                        ui.appendPacketLog("ACK [!] -> " + detail);
                        ui.appendIncomingMessage("Sistem [ACK]", detail);
                        ui.updateAckStatus(true, detail);
                    } else {
                        ui.appendPacketLog("ACK [✗ RED] -> " + detail);
                        ui.appendIncomingMessage("Sistem [GUVENLIK]", detail);
                        ui.updateAckStatus(false, detail);
                    }
                }

                default -> ui.appendPacketLog("RX [BILINMEYEN PAKET] tip=" + frame.type);
            }
        }
    }

    private void notifyProgress(int percent, String text) {
        if (progressListener != null) {
            progressListener.accept(percent, text);
        }
    }

    private static String formatCipherPreview(byte[] data) {
        if (data == null || data.length == 0) return "-";
        int previewLen = Math.min(data.length, 24);
        byte[] slice = Arrays.copyOf(data, previewLen);
        String hex = HexFormat.of().withUpperCase().formatHex(slice);
        return data.length > previewLen ? hex + "... (" + data.length + " B)" : hex;
    }
}