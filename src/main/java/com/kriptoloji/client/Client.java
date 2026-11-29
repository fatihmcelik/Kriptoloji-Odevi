package com.kriptoloji.client;

import com.kriptoloji.crypto.AesEngine;
import com.kriptoloji.crypto.AesPacketHelper;
import com.kriptoloji.crypto.KeyExchangeAlgorithm;
import com.kriptoloji.crypto.KeyExchangeService;
import com.kriptoloji.crypto.ManualAesEngine;
import java.io.*;
import java.net.*;
import java.nio.charset.*;
import java.nio.file.*;
import java.util.HexFormat;
import java.util.Scanner;

public class Client {
    private static final int PORT = 5000;
    private static final byte TYPE_TEXT = 1;
    private static final byte TYPE_PDF = 2;
    private static final int MAX_PAYLOAD_SIZE = 50 * 1024 * 1024;

    public static void main(String[] args) {
        Charset consoleCharset = (System.console() != null)
                ? System.console().charset()
                : Charset.defaultCharset();

        try (Scanner scanner = new Scanner(System.in, consoleCharset)) {
            System.out.print("Sunucu IP (varsayilan 127.0.0.1 icin Enter): ");
            String ipInput = scanner.nextLine().trim();
            String serverIp = ipInput.isEmpty() ? "127.0.0.1" : ipInput;

            System.out.print("Istemci adi girin (orn. Istemci1): ");
            String nameInput = scanner.nextLine().trim();
            final String clientName = nameInput.isEmpty() ? "Istemci" : nameInput;

            System.out.println("Calisma Modu Secin:");
            System.out.println("  1 - Guvensiz Mod (Sifresiz)");
            System.out.println("  2 - Guvenli Mod (Manuel AES-128)");
            System.out.print("Seciminiz (1/2): ");
            boolean secureMode = "2".equals(scanner.nextLine().trim());

            KeyExchangeAlgorithm selectedAlgo = null;
            if (secureMode) {
                System.out.println("Anahtar Dagitim Algoritmasi Secin:");
                System.out.println("  1 - RSA-2048");
                System.out.println("  2 - Diffie-Hellman (2048-bit)");
                System.out.println("  3 - ECC (ECDH - secp256r1)");
                System.out.println("  4 - Kyber (ML-KEM-768)");
                System.out.print("Seciminiz (1-4): ");
                selectedAlgo = switch (scanner.nextLine().trim()) {
                    case "1" -> KeyExchangeAlgorithm.RSA_2048;
                    case "2" -> KeyExchangeAlgorithm.DH_2048;
                    case "3" -> KeyExchangeAlgorithm.ECDH;
                    case "4" -> KeyExchangeAlgorithm.KYBER_768;
                    default -> KeyExchangeAlgorithm.KYBER_768;
                };
            }

            try (
                Socket socket = new Socket(serverIp, PORT);
                DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
                DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()))
            ) {
                out.writeUTF(clientName);
                out.writeBoolean(secureMode);

                byte[] derivedAesKey = null;
                if (secureMode) {
                    out.writeUTF(selectedAlgo.name());
                    out.flush();

                    System.out.println("[HANDSHAKE] " + selectedAlgo.getDisplayName() + " anahtar degisimi baslatildi...");
                    byte[] serverPublicBytes = readBytes(in);

                    KeyExchangeService keyExchangeService = new KeyExchangeService();
                    KeyExchangeService.SenderResponse response =
                            keyExchangeService.processSender(selectedAlgo, serverPublicBytes);
                    derivedAesKey = response.aesKey;

                    writeBytes(out, response.payloadBytes);
                    out.flush();

                    int totalBytes = serverPublicBytes.length + response.payloadBytes.length;
                    String keyHex = HexFormat.of().withUpperCase().formatHex(derivedAesKey);
                    System.out.printf(
                            "[HANDSHAKE TAMAM] Algoritma: %s | Istemci Sure: %.2f ms | Toplam Paket: %d byte | AES-128: %s%n",
                            selectedAlgo.getDisplayName(), response.exchangeTimeMs, totalBytes, keyHex);
                } else {
                    out.flush();
                }

                final boolean isSecure = secureMode;
                final byte[] sessionAesKey = derivedAesKey;
                final AesEngine sendEngine = new ManualAesEngine();
                final AesEngine recvEngine = new ManualAesEngine();

                System.out.println("[BAGLANDI] Sunucuya baglanildi (" + (isSecure ? "GUVENLI MOD" : "GUVENSIZ MOD") + ").");
                System.out.println("Komutlar: Metin yazip Enter'a basin | PDF icin: /pdf C:\\yol\\dosya.pdf | Cikis: exit");

                Thread listener = new Thread(() -> {
                    try {
                        while (true) {
                            byte type = in.readByte();
                            byte[] rawSender = readBytes(in);
                            String sender = new String(
                                    decryptIfSecure(recvEngine, rawSender, isSecure, sessionAesKey),
                                    StandardCharsets.UTF_8);

                            if (type == TYPE_TEXT) {
                                byte[] rawPayload = readBytes(in);
                                byte[] plainPayload = decryptIfSecure(recvEngine, rawPayload, isSecure, sessionAesKey);
                                String msg = new String(plainPayload, StandardCharsets.UTF_8);
                                System.out.println("\n<< [" + sender + "]: " + msg);
                                System.out.print(">> ");

                            } else if (type == TYPE_PDF) {
                                byte[] rawFileName = readBytes(in);
                                byte[] rawFileBytes = readBytes(in);

                                String origFileName = new String(
                                        decryptIfSecure(recvEngine, rawFileName, isSecure, sessionAesKey),
                                        StandardCharsets.UTF_8);
                                String safeFileName = Paths.get(origFileName).getFileName().toString();
                                byte[] plainFileBytes = decryptIfSecure(recvEngine, rawFileBytes, isSecure, sessionAesKey);

                                Path outDir = Paths.get("received_" + clientName);
                                Files.createDirectories(outDir);
                                Path outFile = outDir.resolve(safeFileName);
                                Files.write(outFile, plainFileBytes);

                                System.out.println("\n<< [" + sender + "] PDF gonderdi: " + safeFileName
                                        + " (" + plainFileBytes.length + " byte) -> Kaydedildi: "
                                        + outFile.toAbsolutePath());
                                System.out.print(">> ");
                            }
                        }
                    } catch (Exception e) {
                        System.out.println("\n[SUNUCU BAGLANTISI KESILDI]");
                    }
                });
                listener.setDaemon(true);
                listener.start();

                while (true) {
                    System.out.print(">> ");
                    String input = scanner.nextLine();
                    if ("exit".equalsIgnoreCase(input.trim())) break;
                    if (input.isEmpty()) continue;

                    if (input.startsWith("/pdf ")) {
                        String rawPath = input.substring(5).trim().replace("\"", "");
                        Path pdfPath = Paths.get(rawPath);

                        if (!Files.exists(pdfPath) || !Files.isRegularFile(pdfPath)) {
                            System.out.println("[UYARI] Dosya bulunamadi: " + pdfPath);
                            continue;
                        }
                        if (!pdfPath.getFileName().toString().toLowerCase().endsWith(".pdf")) {
                            System.out.println("[UYARI] Sadece .pdf dosyalari gonderilebilir.");
                            continue;
                        }

                        byte[] plainFileBytes = Files.readAllBytes(pdfPath);
                        byte[] fileNameBytes = encryptIfSecure(
                                sendEngine,
                                pdfPath.getFileName().toString().getBytes(StandardCharsets.UTF_8),
                                isSecure,
                                sessionAesKey);
                        byte[] payloadBytes = encryptIfSecure(sendEngine, plainFileBytes, isSecure, sessionAesKey);

                        out.writeByte(TYPE_PDF);
                        writeBytes(out, fileNameBytes);
                        writeBytes(out, payloadBytes);
                        out.flush();

                        if (isSecure) {
                            System.out.println("[GONDERILDI - SIFRELI] PDF: " + pdfPath.getFileName()
                                    + " (Duz: " + plainFileBytes.length + " byte -> Sifreli: " + payloadBytes.length + " byte)");
                        } else {
                            System.out.println("[GONDERILDI] PDF: " + pdfPath.getFileName()
                                    + " (" + plainFileBytes.length + " byte)");
                        }
                    } else {
                        byte[] plainMsgBytes = input.getBytes(StandardCharsets.UTF_8);
                        byte[] payloadBytes = encryptIfSecure(sendEngine, plainMsgBytes, isSecure, sessionAesKey);

                        out.writeByte(TYPE_TEXT);
                        writeBytes(out, payloadBytes);
                        out.flush();
                    }
                }
            } catch (Exception e) {
                System.err.println("[HATA] Baglanti veya sifreleme hatasi: " + e.getMessage());
            }
        }
    }

    private static byte[] encryptIfSecure(AesEngine engine, byte[] data, boolean secure, byte[] key) throws Exception {
        if (!secure) return data;
        return AesPacketHelper.encryptWithIv(engine, data, key);
    }

    private static byte[] decryptIfSecure(AesEngine engine, byte[] data, boolean secure, byte[] key) throws Exception {
        if (!secure) return data;
        return AesPacketHelper.decryptWithIv(engine, data, key);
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
}