package com.kriptoloji.server;

import com.kriptoloji.crypto.AesEngine;
import com.kriptoloji.crypto.AesPacketHelper;
import com.kriptoloji.crypto.KeyExchangeAlgorithm;
import com.kriptoloji.crypto.KeyExchangeService;
import com.kriptoloji.crypto.ManualAesEngine;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

public class Server {
    private static final int PORT = 5000;
    private static final byte TYPE_TEXT = 1;
    private static final byte TYPE_PDF = 2;
    private static final int MAX_PAYLOAD_SIZE = 50 * 1024 * 1024; // 50 MB sinir
    private static final List<ClientHandler> clients = new CopyOnWriteArrayList<>();

    public static void main(String[] args) {
        System.out.println("[SUNUCU] Port " + PORT + " dinleniyor (GUVENSIZ & GUVENLI MOD HAZIR)...");
        try (ServerSocket serverSocket = new ServerSocket(PORT)) {
            while (true) {
                Socket socket = serverSocket.accept();
                ClientHandler handler = new ClientHandler(socket);
                clients.add(handler);
                new Thread(handler).start();
            }
        } catch (IOException e) {
            System.err.println("[HATA] Sunucu baslatilamadi: " + e.getMessage());
        }
    }

    static void forwardText(String senderName, byte[] plainPayload, ClientHandler sender) {
        for (ClientHandler client : clients) {
            if (client != sender && client.isReady()) {
                client.sendText(senderName, plainPayload);
            }
        }
    }

    static void forwardPdf(String senderName, String fileName, byte[] plainPayload, ClientHandler sender) {
        for (ClientHandler client : clients) {
            if (client != sender && client.isReady()) {
                client.sendPdf(senderName, fileName, plainPayload);
            }
        }
    }

    private static void writeBytes(DataOutputStream out, byte[] data) throws IOException {
        out.writeInt(data.length);
        out.write(data);
    }

    private static byte[] readBytes(DataInputStream in) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > MAX_PAYLOAD_SIZE) {
            throw new IOException("Gecersiz paket boyutu: " + len);
        }
        byte[] data = new byte[len];
        in.readFully(data);
        return data;
    }

    private static class ClientHandler implements Runnable {
        private final Socket socket;
        private final KeyExchangeService keyExchangeService = new KeyExchangeService();
        private final AesEngine decryptEngine = new ManualAesEngine();
        private final AesEngine encryptEngine = new ManualAesEngine();

        private DataOutputStream out;
        private String clientName = "Bilinmeyen";
        private boolean secureMode = false;
        private byte[] aesKey = null;
        private volatile boolean ready = false;

        ClientHandler(Socket socket) {
            this.socket = socket;
        }

        boolean isReady() {
            return ready;
        }

        @Override
        public void run() {
            try (
                DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
                DataOutputStream dos = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()))
            ) {
                this.out = dos;
                this.clientName = in.readUTF();
                this.secureMode = in.readBoolean();
                String ip = socket.getInetAddress().getHostAddress();

                if (secureMode) {
                    String algoName = in.readUTF();
                    KeyExchangeAlgorithm algorithm = KeyExchangeAlgorithm.valueOf(algoName);

                    // 1. Sunucu (Receiver) anahtar ciftini uretip acik anahtari istemciye gonderir
                    KeyExchangeService.ReceiverSession session = keyExchangeService.initReceiver(algorithm);
                    writeBytes(out, session.publicBytes);
                    out.flush();

                    // 2. Istemciden (Sender) gelen karsi yaniti alir ve ortak AES-128 anahtarini hesaplar
                    byte[] clientPayload = readBytes(in);
                    long finishStart = System.nanoTime();
                    this.aesKey = keyExchangeService.finalizeReceiver(session, clientPayload);
                    double finishMs = (System.nanoTime() - finishStart) / 1_000_000.0;

                    int totalHandshakeBytes = session.publicBytes.length + clientPayload.length;
                    String keyHex = HexFormat.of().withUpperCase().formatHex(this.aesKey);

                    System.out.printf(
                            "[BAGLANDI - GUVENLI] %s (%s) | Algoritma: %s | Anahtar Uretim: %.2f ms | Sonlandirma: %.2f ms | Handshake: %d byte | AES-128: %s%n",
                            clientName, ip, algorithm.getDisplayName(), session.keyGenTimeMs, finishMs, totalHandshakeBytes, keyHex);
                } else {
                    System.out.println("[BAGLANDI - GUVENSIZ] " + clientName + " (" + ip + ")");
                }

                this.ready = true;

                while (true) {
                    byte type = in.readByte();

                    if (type == TYPE_TEXT) {
                        byte[] rawPayload = readBytes(in);
                        byte[] plainPayload = decryptIfSecure(rawPayload);
                        String message = new String(plainPayload, StandardCharsets.UTF_8);

                        if (secureMode) {
                            System.out.println("[METIN - GUVENLI] " + clientName + ": " + message
                                    + " (Sifreli: " + rawPayload.length + " byte -> Cozuldu: " + plainPayload.length + " byte)");
                        } else {
                            System.out.println("[METIN - GUVENSIZ] " + clientName + ": " + message
                                    + " (" + plainPayload.length + " byte)");
                        }
                        forwardText(clientName, plainPayload, this);

                    } else if (type == TYPE_PDF) {
                        byte[] rawFileName = readBytes(in);
                        byte[] rawFileBytes = readBytes(in);

                        String origFileName = new String(decryptIfSecure(rawFileName), StandardCharsets.UTF_8);
                        String safeFileName = Paths.get(origFileName).getFileName().toString();
                        byte[] plainFileBytes = decryptIfSecure(rawFileBytes);

                        Path saveDir = Paths.get("server_files");
                        Files.createDirectories(saveDir);
                        Path savedPath = saveDir.resolve(System.currentTimeMillis() + "_" + safeFileName);
                        Files.write(savedPath, plainFileBytes);

                        if (secureMode) {
                            System.out.println("[PDF - GUVENLI] " + clientName + " -> " + safeFileName
                                    + " (Sifreli: " + rawFileBytes.length + " byte -> Cozuldu: " + plainFileBytes.length
                                    + " byte) | Kaydedildi: " + savedPath);
                        } else {
                            System.out.println("[PDF - GUVENSIZ] " + clientName + " -> " + safeFileName
                                    + " (" + plainFileBytes.length + " byte) | Kaydedildi: " + savedPath);
                        }
                        forwardPdf(clientName, safeFileName, plainFileBytes, this);
                    }
                }
            } catch (EOFException e) {
                System.out.println("[AYRILDI] " + clientName);
            } catch (Exception e) {
                System.out.println("[BAGLANTI KOPTU] " + clientName + " (" + e.getMessage() + ")");
            } finally {
                ready = false;
                clients.remove(this);
                try { socket.close(); } catch (IOException ignored) {}
            }
        }

        private byte[] decryptIfSecure(byte[] data) throws Exception {
            if (!secureMode) return data;
            return AesPacketHelper.decryptWithIv(decryptEngine, data, aesKey);
        }

        private byte[] encryptIfSecure(byte[] data) throws Exception {
            if (!secureMode) return data;
            return AesPacketHelper.encryptWithIv(encryptEngine, data, aesKey);
        }

        synchronized void sendText(String senderName, byte[] plainPayload) {
            try {
                if (!ready || out == null) return;
                byte[] senderBytes = encryptIfSecure(senderName.getBytes(StandardCharsets.UTF_8));
                byte[] payloadBytes = encryptIfSecure(plainPayload);

                out.writeByte(TYPE_TEXT);
                writeBytes(out, senderBytes);
                writeBytes(out, payloadBytes);
                out.flush();
            } catch (Exception e) {
                System.err.println("[ILETIM HATASI] " + clientName + ": " + e.getMessage());
            }
        }

        synchronized void sendPdf(String senderName, String fileName, byte[] plainPayload) {
            try {
                if (!ready || out == null) return;
                byte[] senderBytes = encryptIfSecure(senderName.getBytes(StandardCharsets.UTF_8));
                byte[] fileNameBytes = encryptIfSecure(fileName.getBytes(StandardCharsets.UTF_8));
                byte[] payloadBytes = encryptIfSecure(plainPayload);

                out.writeByte(TYPE_PDF);
                writeBytes(out, senderBytes);
                writeBytes(out, fileNameBytes);
                writeBytes(out, payloadBytes);
                out.flush();
            } catch (Exception e) {
                System.err.println("[PDF ILETIM HATASI] " + clientName + ": " + e.getMessage());
            }
        }
    }
}