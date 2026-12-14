package com.kriptoloji.server;

import com.kriptoloji.crypto.AesEngine;
import com.kriptoloji.crypto.KeyDerivationService;
import com.kriptoloji.crypto.KeyExchangeAlgorithm;
import com.kriptoloji.crypto.KeyExchangeService;
import com.kriptoloji.crypto.ManualAesEngine;
import com.kriptoloji.protocol.ProtocolV2;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public class Server {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final List<ClientHandler> clients = new CopyOnWriteArrayList<>();
    private static final Object NAME_LOCK = new Object();
    private static final AtomicInteger GLOBAL_FORWARD_FILE_ID = new AtomicInteger(1000);

    public static void main(String[] args) {
        int port = ProtocolV2.DEFAULT_PORT;
        if (args.length > 0) {
            port = Integer.parseInt(args[0]);
        }

        log("SUNUCU", "Port " + port + " dinleniyor (Protokol V2 | HKDF + HMAC-SHA256 + Dilithium3 + Parcali PDF + ACK)...");
        try (ServerSocket serverSocket = new ServerSocket(port)) {
            while (true) {
                Socket socket = serverSocket.accept();
                ClientHandler handler = new ClientHandler(socket);
                new Thread(handler).start();
            }
        } catch (IOException e) {
            log("HATA", "Sunucu baslatilamadi: " + e.getMessage());
        }
    }

    private static void log(String tag, String message) {
        String ts = LocalTime.now().format(TIME_FMT);
        System.out.println("[" + ts + "] [" + tag + "] " + message);
    }

    private static String assignUniqueName(String requested, ClientHandler self) {
        String base = (requested == null || requested.isBlank()) ? "Istemci" : requested.trim();
        synchronized (NAME_LOCK) {
            String candidate = base;
            int suffix = 2;
            while (isNameTaken(candidate, self)) {
                candidate = base + "_" + suffix++;
            }
            self.clientName = candidate;
            clients.add(self);
            return candidate;
        }
    }

    private static boolean isNameTaken(String name, ClientHandler self) {
        for (ClientHandler c : clients) {
            if (c != self && name.equalsIgnoreCase(c.clientName)) {
                return true;
            }
        }
        return false;
    }

    private static int forwardText(String senderName, long msgId, String message, ClientHandler sender) {
        int delivered = 0;
        for (ClientHandler client : clients) {
            if (client != sender && client.isReady()) {
                if (client.sendText(senderName, msgId, message)) {
                    delivered++;
                }
            }
        }
        return delivered;
    }

    private static int forwardPdfFile(
            String senderName, String fileName, Path savedPath, long totalSize, int totalChunks, ClientHandler sender) {
        int delivered = 0;
        int forwardFileId = GLOBAL_FORWARD_FILE_ID.incrementAndGet();
        for (ClientHandler client : clients) {
            if (client != sender && client.isReady()) {
                if (client.sendPdfChunked(senderName, forwardFileId, fileName, savedPath, totalSize, totalChunks)) {
                    delivered++;
                }
            }
        }
        return delivered;
    }

    private static final class IncomingPdfTransfer {
        final String safeFileName;
        final long totalSize;
        final int totalChunks;
        final Path tempPath;
        final OutputStream fileOut;
        int receivedChunks = 0;
        long receivedBytes = 0;

        IncomingPdfTransfer(String safeFileName, long totalSize, int totalChunks, Path tempPath)
                throws IOException {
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

    private static class ClientHandler implements Runnable {
        private final Socket socket;
        private final Object writeLock = new Object();
        private final KeyExchangeService keyExchangeService = new KeyExchangeService();
        private final AesEngine decryptEngine = new ManualAesEngine();
        private final AesEngine encryptEngine = new ManualAesEngine();
        private final AtomicLong sendSeq = new AtomicLong(0);
        private final Map<Integer, IncomingPdfTransfer> activeTransfers = new HashMap<>();

        private DataOutputStream out;
        private volatile String clientName = "Bilinmeyen";
        private boolean secureMode = false;
        private boolean benchmarkOnly = false;
        private KeyDerivationService.SessionKeys sessionKeys = null;
        private long lastAcceptedRecvSeq = 0;
        private volatile boolean ready = false;

        ClientHandler(Socket socket) {
            this.socket = socket;
        }

        boolean isReady() {
            return ready;
        }

        @Override
        public void run() {
            String ip = socket.getInetAddress().getHostAddress();
            try (
                DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
                DataOutputStream dos = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()))
            ) {
                this.out = dos;

                String requestedName = ProtocolV2.readString(in);
                this.secureMode = in.readBoolean();
                this.benchmarkOnly = in.readBoolean();

                if (benchmarkOnly) {
                    this.clientName = "BENCHMARK";
                } else {
                    assignUniqueName(requestedName, this);
                }

                if (secureMode) {
                    String algoName = ProtocolV2.readString(in);
                    KeyExchangeAlgorithm algorithm = KeyExchangeAlgorithm.valueOf(algoName);

                    KeyExchangeService.ReceiverSession session = keyExchangeService.initReceiver(algorithm);
                    byte[] signature = ProtocolV2.signHandshakePublicKey(session.publicBytes);

                    synchronized (writeLock) {
                        out.writeDouble(session.keyGenTimeMs);
                        ProtocolV2.writeBytes(out, session.publicBytes);
                        ProtocolV2.writeBytes(out, signature);
                        out.flush();
                    }

                    byte[] clientPayload = ProtocolV2.readBytes(in);
                    long finishStart = System.nanoTime();
                    byte[] sharedSecret = keyExchangeService.finalizeReceiver(session, clientPayload);
                    this.sessionKeys = KeyDerivationService.deriveSessionKeys(sharedSecret);
                    double finishMs = (System.nanoTime() - finishStart) / 1_000_000.0;

                    if (!benchmarkOnly) {
                        int totalHandshakeBytes = session.publicBytes.length + clientPayload.length;
                        String keyHex = HexFormat.of().withUpperCase().formatHex(sharedSecret);
                        log("BAGLANDI - GUVENLI", String.format(
                                Locale.US,
                                "%s (%s) | Algoritma: %s | Anahtar Uretim: %.2f ms | Sonlandirma: %.2f ms | Handshake: %d B | Imza: %d B | Ortak Sir: %s | HKDF+HMAC Aktif",
                                clientName, ip, algorithm.getDisplayName(), session.keyGenTimeMs, finishMs,
                                totalHandshakeBytes, signature.length, keyHex));
                    }
                } else {
                    this.sessionKeys = null;
                    if (!benchmarkOnly) {
                        log("BAGLANDI - GUVENSIZ", clientName + " (" + ip + ")");
                    }
                }

                sendAck(ProtocolV2.TYPE_HANDSHAKE, 0, ProtocolV2.ACK_OK, clientName);

                if (benchmarkOnly) {
                    return;
                }

                this.ready = true;

                while (true) {
                    ProtocolV2.Frame frame;
                    try {
                        frame = ProtocolV2.readFrame(
                                in, ProtocolV2.DIR_C2S, lastAcceptedRecvSeq, secureMode, decryptEngine, sessionKeys);
                        lastAcceptedRecvSeq = frame.seqNo;
                    } catch (ProtocolV2.ReplayException e) {
                        log("GUVENLIK IHLALI - REPLAY", clientName + " -> " + e.getMessage());
                        sendAck(ProtocolV2.TYPE_TEXT, 0, ProtocolV2.ACK_ERROR, "REPLAY REDDI: " + e.getMessage());
                        continue;
                    } catch (ProtocolV2.PacketIntegrityException e) {
                        log("GUVENLIK IHLALI - HMAC/BUTUNLUK", clientName + " -> " + e.getMessage());
                        sendAck(ProtocolV2.TYPE_TEXT, 0, ProtocolV2.ACK_ERROR, "HMAC REDDI: " + e.getMessage());
                        continue;
                    }

                    handleFrame(frame);
                }
            } catch (EOFException e) {
                if (!benchmarkOnly) {
                    log("AYRILDI", clientName);
                }
            } catch (Exception e) {
                if (!benchmarkOnly) {
                    log("BAGLANTI KOPTU", clientName + " (" + e.getMessage() + ")");
                }
            } finally {
                ready = false;
                clients.remove(this);
                for (IncomingPdfTransfer transfer : activeTransfers.values()) {
                    transfer.abort();
                }
                activeTransfers.clear();
                try { socket.close(); } catch (IOException ignored) {}
            }
        }

        private void handleFrame(ProtocolV2.Frame frame) throws Exception {
            try (DataInputStream bodyIn = new DataInputStream(new ByteArrayInputStream(frame.plainBody))) {
                switch (frame.type) {
                    case ProtocolV2.TYPE_TEXT -> {
                        long msgId = bodyIn.readLong();
                        String message = ProtocolV2.readString(bodyIn);

                        if (message.isBlank()) {
                            sendAck(ProtocolV2.TYPE_TEXT, msgId, ProtocolV2.ACK_ERROR, "Bos mesaj reddedildi.");
                            return;
                        }

                        if (secureMode) {
                            log("METIN - GUVENLI", clientName + " [seq=" + frame.seqNo + ", HMAC=" + frame.macLength + "B ✓]: "
                                    + message + " (Paket: " + frame.wireBody.length + " B -> Cozuldu: " + frame.plainBody.length + " B)");
                        } else {
                            log("METIN - GUVENSIZ", clientName + " [seq=" + frame.seqNo + "]: " + message);
                        }

                        int delivered = forwardText(clientName, msgId, message, this);
                        if (delivered > 0) {
                            sendAck(ProtocolV2.TYPE_TEXT, msgId, ProtocolV2.ACK_OK,
                                    "Mesaj teslim edildi (" + delivered + " istemci)");
                        } else {
                            sendAck(ProtocolV2.TYPE_TEXT, msgId, ProtocolV2.ACK_NO_RECIPIENT,
                                    "Sunucu aldi, baska bagli istemci yok.");
                        }
                    }

                    case ProtocolV2.TYPE_PDF_START -> {
                        int fileId = bodyIn.readInt();
                        String origFileName = ProtocolV2.readString(bodyIn);
                        long totalSize = bodyIn.readLong();
                        int totalChunks = bodyIn.readInt();

                        String safeFileName = Paths.get(origFileName).getFileName().toString();
                        if (!safeFileName.toLowerCase(Locale.ROOT).endsWith(".pdf")
                                || totalSize <= 0
                                || totalSize > ProtocolV2.MAX_PDF_SIZE
                                || totalChunks <= 0) {
                            sendAck(ProtocolV2.TYPE_PDF_START, fileId, ProtocolV2.ACK_ERROR,
                                    "Gecersiz PDF dosyasi veya boyut siniri asildi.");
                            return;
                        }

                        Path saveDir = Paths.get("server_files");
                        Files.createDirectories(saveDir);
                        Path tempPath = saveDir.resolve("tmp_" + System.currentTimeMillis() + "_" + fileId + ".part");

                        IncomingPdfTransfer old = activeTransfers.put(
                                fileId, new IncomingPdfTransfer(safeFileName, totalSize, totalChunks, tempPath));
                        if (old != null) {
                            old.abort();
                        }

                        log("PDF BASLADI", clientName + " -> " + safeFileName + " (" + totalSize + " B, " + totalChunks + " parca)");
                    }

                    case ProtocolV2.TYPE_PDF_CHUNK -> {
                        int fileId = bodyIn.readInt();
                        int chunkIndex = bodyIn.readInt();
                        byte[] chunkData = ProtocolV2.readBytes(bodyIn);

                        IncomingPdfTransfer transfer = activeTransfers.get(fileId);
                        if (transfer == null) {
                            sendAck(ProtocolV2.TYPE_PDF_CHUNK, fileId, ProtocolV2.ACK_ERROR, "Aktif PDF transferi bulunamadi.");
                            return;
                        }
                        if (chunkIndex != transfer.receivedChunks
                                || transfer.receivedBytes + chunkData.length > transfer.totalSize) {
                            transfer.abort();
                            activeTransfers.remove(fileId);
                            sendAck(ProtocolV2.TYPE_PDF_CHUNK, fileId, ProtocolV2.ACK_ERROR, "PDF parca sirasi veya boyutu bozuk.");
                            return;
                        }

                        transfer.fileOut.write(chunkData);
                        transfer.receivedChunks++;
                        transfer.receivedBytes += chunkData.length;
                    }

                    case ProtocolV2.TYPE_PDF_END -> {
                        int fileId = bodyIn.readInt();
                        int expectedChunks = bodyIn.readInt();

                        IncomingPdfTransfer transfer = activeTransfers.remove(fileId);
                        if (transfer == null) {
                            sendAck(ProtocolV2.TYPE_PDF_END, fileId, ProtocolV2.ACK_ERROR, "Tamamlanacak PDF bulunamadi.");
                            return;
                        }
                        if (transfer.receivedChunks != expectedChunks || transfer.receivedBytes != transfer.totalSize) {
                            transfer.abort();
                            sendAck(ProtocolV2.TYPE_PDF_END, fileId, ProtocolV2.ACK_ERROR, "PDF eksik parca nedeniyle iptal edildi.");
                            return;
                        }

                        transfer.fileOut.flush();
                        transfer.fileOut.close();

                        Path finalPath = transfer.tempPath.getParent()
                                .resolve(System.currentTimeMillis() + "_" + transfer.safeFileName);
                        Files.move(transfer.tempPath, finalPath, StandardCopyOption.REPLACE_EXISTING);

                        log(secureMode ? "PDF - GUVENLI (HMAC ✓)" : "PDF - GUVENSIZ",
                                clientName + " -> " + transfer.safeFileName
                                        + " (" + transfer.totalSize + " B, " + transfer.totalChunks + " parca) | Kaydedildi: " + finalPath);

                        int delivered = forwardPdfFile(
                                clientName, transfer.safeFileName, finalPath, transfer.totalSize, transfer.totalChunks, this);

                        if (delivered > 0) {
                            sendAck(ProtocolV2.TYPE_PDF_END, fileId, ProtocolV2.ACK_OK,
                                    transfer.safeFileName + " teslim edildi (" + delivered + " istemci)");
                        } else {
                            sendAck(ProtocolV2.TYPE_PDF_END, fileId, ProtocolV2.ACK_NO_RECIPIENT,
                                    transfer.safeFileName + " sunucuya kaydedildi, baska bagli istemci yok.");
                        }
                    }

                    default -> log("UYARI", clientName + " bilinmeyen paket tipi gonderdi: " + frame.type);
                }
            }
        }

        private void sendFrame(byte type, byte[] plainBody) throws Exception {
            synchronized (writeLock) {
                if (out == null) return;
                long seq = sendSeq.incrementAndGet();
                ProtocolV2.writeFrame(
                        out, type, seq, ProtocolV2.DIR_S2C, plainBody, secureMode, encryptEngine, sessionKeys, false);
            }
        }

        private void sendAck(byte refType, long refId, byte status, String message) {
            try {
                byte[] ackBody = ProtocolV2.encodeAck(refType, refId, status, message);
                sendFrame(ProtocolV2.TYPE_ACK, ackBody);
            } catch (Exception e) {
                log("ACK HATASI", clientName + ": " + e.getMessage());
            }
        }

        boolean sendText(String senderName, long msgId, String message) {
            try {
                if (!ready) return false;
                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                try (DataOutputStream dos = new DataOutputStream(baos)) {
                    ProtocolV2.writeString(dos, senderName);
                    dos.writeLong(msgId);
                    ProtocolV2.writeString(dos, message);
                }
                sendFrame(ProtocolV2.TYPE_TEXT, baos.toByteArray());
                return true;
            } catch (Exception e) {
                log("ILETIM HATASI", clientName + ": " + e.getMessage());
                return false;
            }
        }

        boolean sendPdfChunked(
                String senderName, int fileId, String fileName, Path savedPath, long totalSize, int totalChunks) {
            try {
                if (!ready) return false;

                ByteArrayOutputStream startBaos = new ByteArrayOutputStream();
                try (DataOutputStream dos = new DataOutputStream(startBaos)) {
                    ProtocolV2.writeString(dos, senderName);
                    dos.writeInt(fileId);
                    ProtocolV2.writeString(dos, fileName);
                    dos.writeLong(totalSize);
                    dos.writeInt(totalChunks);
                }
                sendFrame(ProtocolV2.TYPE_PDF_START, startBaos.toByteArray());

                byte[] buffer = new byte[ProtocolV2.CHUNK_SIZE];
                int chunkIndex = 0;
                try (InputStream fis = new BufferedInputStream(Files.newInputStream(savedPath))) {
                    int read;
                    while ((read = fis.read(buffer)) != -1) {
                        byte[] chunk = (read == buffer.length) ? buffer : java.util.Arrays.copyOf(buffer, read);
                        ByteArrayOutputStream chunkBaos = new ByteArrayOutputStream();
                        try (DataOutputStream dos = new DataOutputStream(chunkBaos)) {
                            dos.writeInt(fileId);
                            dos.writeInt(chunkIndex);
                            ProtocolV2.writeBytes(dos, chunk);
                        }
                        sendFrame(ProtocolV2.TYPE_PDF_CHUNK, chunkBaos.toByteArray());
                        chunkIndex++;
                    }
                }

                ByteArrayOutputStream endBaos = new ByteArrayOutputStream();
                try (DataOutputStream dos = new DataOutputStream(endBaos)) {
                    dos.writeInt(fileId);
                    dos.writeInt(chunkIndex);
                }
                sendFrame(ProtocolV2.TYPE_PDF_END, endBaos.toByteArray());
                return true;
            } catch (Exception e) {
                log("PDF ILETIM HATASI", clientName + ": " + e.getMessage());
                return false;
            }
        }
    }
}