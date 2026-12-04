package com.kriptoloji.client;

import com.kriptoloji.crypto.AesEngine;
import com.kriptoloji.crypto.AesPacketHelper;
import com.kriptoloji.crypto.KeyExchangeAlgorithm;
import com.kriptoloji.crypto.KeyExchangeService;
import com.kriptoloji.crypto.ManualAesEngine;
import com.kriptoloji.ui.ClientUI;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HexFormat;

public class SocketClientBridge implements ClientUI.ClientNetworkBridge {

    private static final byte TYPE_TEXT = 1;
    private static final byte TYPE_PDF = 2;
    private static final int MAX_PAYLOAD_SIZE = 50 * 1024 * 1024;

    private final ClientUI ui;
    private final Object writeLock = new Object();

    private Socket socket;
    private DataOutputStream out;
    private DataInputStream in;
    private AesEngine sendEngine;
    private AesEngine recvEngine;
    private byte[] sessionAesKey;
    private boolean secureMode;
    private String clientName;

    public SocketClientBridge(ClientUI ui) {
        this.ui = ui;
    }

    @Override
    public ClientUI.HandshakeMetrics connect(
            String host,
            int port,
            String clientName,
            boolean secureMode,
            KeyExchangeAlgorithm algorithm) throws Exception {

        this.clientName = (clientName == null || clientName.isBlank()) ? "Istemci" : clientName.trim();
        this.secureMode = secureMode;

        socket = new Socket(host, port);
        out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
        in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));

        synchronized (writeLock) {
            out.writeUTF(this.clientName);
            out.writeBoolean(secureMode);

            if (secureMode) {
                out.writeUTF(algorithm.name());
                out.flush();

                byte[] serverPublicBytes = readBytes(in);

                KeyExchangeService keyExchangeService = new KeyExchangeService();
                KeyExchangeService.SenderResponse response =
                        keyExchangeService.processSender(algorithm, serverPublicBytes);
                this.sessionAesKey = response.aesKey;

                writeBytes(out, response.payloadBytes);
                out.flush();

                this.sendEngine = new ManualAesEngine();
                this.recvEngine = new ManualAesEngine();

                startIncomingListener();

                int totalBytes = serverPublicBytes.length + response.payloadBytes.length;
                String keyHex = HexFormat.of().withUpperCase().formatHex(sessionAesKey);
                return new ClientUI.HandshakeMetrics(keyHex, response.exchangeTimeMs, totalBytes);
            } else {
                out.flush();
                this.sessionAesKey = null;
                this.sendEngine = null;
                this.recvEngine = null;

                startIncomingListener();
                return new ClientUI.HandshakeMetrics("Yok (Açık Metin)", 0.0, 0);
            }
        }
    }

    @Override
    public void sendMessage(String message) throws Exception {
        byte[] plainBytes = message.getBytes(StandardCharsets.UTF_8);
        byte[] payloadBytes = encryptIfSecure(sendEngine, plainBytes);

        synchronized (writeLock) {
            out.writeByte(TYPE_TEXT);
            writeBytes(out, payloadBytes);
            out.flush();
        }

        if (secureMode) {
            ui.appendPacketLog("TX [AES-128 ŞİFRELİ METİN] -> Boyut: " + payloadBytes.length
                    + " B | Şifreli Veri: " + formatCipherPreview(payloadBytes));
        } else {
            ui.appendPacketLog("TX [DÜZ METİN] -> Boyut: " + payloadBytes.length + " B | Veri: " + message);
        }
    }

    @Override
    public void sendPdf(File pdfFile, byte[] fileBytes) throws Exception {
        byte[] fileNameBytes = encryptIfSecure(
                sendEngine, pdfFile.getName().getBytes(StandardCharsets.UTF_8));
        byte[] payloadBytes = encryptIfSecure(sendEngine, fileBytes);

        synchronized (writeLock) {
            out.writeByte(TYPE_PDF);
            writeBytes(out, fileNameBytes);
            writeBytes(out, payloadBytes);
            out.flush();
        }

        if (secureMode) {
            ui.appendPacketLog("TX [AES-128 ŞİFRELİ PDF] -> " + pdfFile.getName()
                    + " | Ham: " + fileBytes.length + " B -> Şifreli: " + payloadBytes.length
                    + " B | Başlık Hex: " + formatCipherPreview(payloadBytes));
        } else {
            ui.appendPacketLog("TX [AÇIK PDF] -> " + pdfFile.getName() + " (" + fileBytes.length + " B)");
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
                    byte type = in.readByte();
                    byte[] rawSender = readBytes(in);
                    String sender = new String(decryptIfSecure(recvEngine, rawSender), StandardCharsets.UTF_8);

                    if (type == TYPE_TEXT) {
                        byte[] rawPayload = readBytes(in);
                        byte[] plainPayload = decryptIfSecure(recvEngine, rawPayload);
                        String msg = new String(plainPayload, StandardCharsets.UTF_8);

                        ui.appendIncomingMessage(sender, msg);
                        if (secureMode) {
                            ui.appendPacketLog("RX [AES-128 ŞİFRELİ METİN] (" + sender + ") -> "
                                    + rawPayload.length + " B | Şifreli: " + formatCipherPreview(rawPayload));
                        } else {
                            ui.appendPacketLog("RX [DÜZ METİN] (" + sender + ") -> " + msg);
                        }

                    } else if (type == TYPE_PDF) {
                        byte[] rawFileName = readBytes(in);
                        byte[] rawFileBytes = readBytes(in);

                        String origFileName = new String(
                                decryptIfSecure(recvEngine, rawFileName), StandardCharsets.UTF_8);
                        String safeFileName = Paths.get(origFileName).getFileName().toString();
                        byte[] plainFileBytes = decryptIfSecure(recvEngine, rawFileBytes);

                        Path outDir = Paths.get("received_" + clientName);
                        Files.createDirectories(outDir);
                        Path outFile = outDir.resolve(safeFileName);
                        Files.write(outFile, plainFileBytes);

                        ui.appendIncomingMessage(sender + " [PDF]",
                                safeFileName + " (" + plainFileBytes.length + " byte) -> Kaydedildi: "
                                        + outFile.toAbsolutePath());
                        ui.appendPacketLog("RX [" + (secureMode ? "AES-128 ŞİFRELİ PDF" : "AÇIK PDF")
                                + "] (" + sender + ") -> " + safeFileName + " (" + rawFileBytes.length + " B)");
                    }
                }
            } catch (Exception e) {
                ui.onRemoteDisconnected();
            }
        });
        listener.setDaemon(true);
        listener.start();
    }

    private byte[] encryptIfSecure(AesEngine engine, byte[] data) throws Exception {
        if (!secureMode) {
            return data;
        }
        return AesPacketHelper.encryptWithIv(engine, data, sessionAesKey);
    }

    private byte[] decryptIfSecure(AesEngine engine, byte[] data) throws Exception {
        if (!secureMode) {
            return data;
        }
        return AesPacketHelper.decryptWithIv(engine, data, sessionAesKey);
    }

    private static String formatCipherPreview(byte[] data) {
        int previewLen = Math.min(data.length, 24);
        byte[] slice = new byte[previewLen];
        System.arraycopy(data, 0, slice, 0, previewLen);
        String hex = HexFormat.of().withUpperCase().formatHex(slice);
        return data.length > previewLen ? hex + "... (" + data.length + " B)" : hex;
    }

    private static void writeBytes(DataOutputStream out, byte[] data) throws IOException {
        out.writeInt(data.length);
        out.write(data);
    }

    private static byte[] readBytes(DataInputStream in) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > MAX_PAYLOAD_SIZE) {
            throw new IOException("Geçersiz paket boyutu: " + len);
        }
        byte[] data = new byte[len];
        in.readFully(data);
        return data;
    }
}