package com.kriptoloji.client;

import com.kriptoloji.crypto.AesEngine;
import com.kriptoloji.crypto.KeyExchangeAlgorithm;
import com.kriptoloji.crypto.KeyExchangeService;
import com.kriptoloji.crypto.ManualAesEngine;
import com.kriptoloji.protocol.ProtocolV2;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public class NetworkBenchmarkService {

    public record TrialResult(
            KeyExchangeAlgorithm algorithm,
            int runIndex,
            boolean warmup,
            double serverKeyGenMs,
            double networkExchangeMs,
            int baseWireBytes,
            int signatureBytes) {
        public int totalWireBytes() {
            return baseWireBytes + signatureBytes;
        }
    }

    public record AlgorithmSummary(
            KeyExchangeAlgorithm algorithm,
            double avgKeyGenMs,
            double avgNetworkExchangeMs,
            int baseWireBytes,
            int signatureBytes) {}

    public static List<AlgorithmSummary> runBenchmarkToCsv(String host, int port, int measuredRuns, Path csvOut)
            throws Exception {
        List<TrialResult> allTrials = new ArrayList<>();
        List<AlgorithmSummary> summaries = new ArrayList<>();

        for (KeyExchangeAlgorithm algo : KeyExchangeAlgorithm.values()) {
            // 1. Isinma turu (JVM JIT etkisini ayirmak icin ortalamaya katilmaz)
            TrialResult warmup = executeSingleTrial(host, port, algo, 0, true);
            allTrials.add(warmup);

            double sumKeyGen = 0;
            double sumExchange = 0;
            int baseBytes = 0;
            int sigBytes = 0;

            for (int run = 1; run <= measuredRuns; run++) {
                TrialResult r = executeSingleTrial(host, port, algo, run, false);
                allTrials.add(r);
                sumKeyGen += r.serverKeyGenMs();
                sumExchange += r.networkExchangeMs();
                baseBytes = r.baseWireBytes();
                sigBytes = r.signatureBytes();
            }

            summaries.add(new AlgorithmSummary(
                    algo,
                    sumKeyGen / measuredRuns,
                    sumExchange / measuredRuns,
                    baseBytes,
                    sigBytes));
        }

        try (PrintWriter pw = new PrintWriter(csvOut.toFile(), StandardCharsets.UTF_8)) {
            pw.println("Algoritma,Tur,IsinmaMi,AnahtarUretimMs,AgElSikismaMs,TemelPaketByte,ImzaPaketByte,ToplamPaketByte");
            for (TrialResult t : allTrials) {
                pw.printf(Locale.US, "%s,%d,%s,%.3f,%.3f,%d,%d,%d%n",
                        t.algorithm().getDisplayName(),
                        t.runIndex(),
                        t.warmup() ? "EVET" : "HAYIR",
                        t.serverKeyGenMs(),
                        t.networkExchangeMs(),
                        t.baseWireBytes(),
                        t.signatureBytes(),
                        t.totalWireBytes());
            }
            pw.println();
            pw.println("Algoritma,OrtalamaAnahtarUretimMs,OrtalamaAgElSikismaMs,TemelPaketByte,ImzaPaketByte,ToplamPaketByte");
            for (AlgorithmSummary s : summaries) {
                pw.printf(Locale.US, "%s,%.3f,%.3f,%d,%d,%d%n",
                        s.algorithm().getDisplayName(),
                        s.avgKeyGenMs(),
                        s.avgNetworkExchangeMs(),
                        s.baseWireBytes(),
                        s.signatureBytes(),
                        s.baseWireBytes() + s.signatureBytes());
            }
        }

        return summaries;
    }

    private static TrialResult executeSingleTrial(
            String host, int port, KeyExchangeAlgorithm algo, int runIndex, boolean warmup) throws Exception {

        try (Socket socket = new Socket(host, port);
             DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
             DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()))) {

            ProtocolV2.writeString(out, "BENCH_" + algo.name());
            out.writeBoolean(true); // secureMode
            out.writeBoolean(true); // benchmarkOnly

            long exchangeStart = System.nanoTime();
            ProtocolV2.writeString(out, algo.name());
            out.flush();

            double serverKeyGenMs = in.readDouble();
            byte[] serverPublicBytes = ProtocolV2.readBytes(in);
            byte[] serverSignatureBytes = ProtocolV2.readBytes(in);

            if (!ProtocolV2.verifyHandshakePublicKey(serverPublicBytes, serverSignatureBytes)) {
                throw new SecurityException("Benchmark sirasinda imza dogrulanamadi.");
            }

            KeyExchangeService service = new KeyExchangeService();
            KeyExchangeService.SenderResponse response = service.processSender(algo, serverPublicBytes);

            ProtocolV2.writeBytes(out, response.payloadBytes);
            out.flush();

            AesEngine recvEngine = new ManualAesEngine();
            ProtocolV2.Frame ackFrame = ProtocolV2.readFrame(
                    in, ProtocolV2.DIR_S2C, 0, true, recvEngine, response.aesKey);
            if (ackFrame.type != ProtocolV2.TYPE_ACK) {
                throw new IllegalStateException("Beklenen Handshake ACK gelmedi.");
            }

            double networkExchangeMs = (System.nanoTime() - exchangeStart) / 1_000_000.0;
            int baseBytes = serverPublicBytes.length + response.payloadBytes.length;

            return new TrialResult(
                    algo, runIndex, warmup, serverKeyGenMs, networkExchangeMs, baseBytes, serverSignatureBytes.length);
        }
    }

    public static void main(String[] args) throws Exception {
        String host = args.length > 0 ? args[0] : "127.0.0.1";
        int port = args.length > 1 ? Integer.parseInt(args[1]) : ProtocolV2.DEFAULT_PORT;
        Path csvPath = Paths.get("benchmark_results.csv");

        System.out.println("[BENCHMARK] " + host + ":" + port + " uzerinde 1 isinma + 10 olcum baslatiliyor...");
        List<AlgorithmSummary> summaries = runBenchmarkToCsv(host, port, 10, csvPath);

        System.out.println("\n=== GERCEK AG EL SIKISMA SONUCLARI (10 TUR ORTALAMASI) ===");
        System.out.printf("%-26s | %14s | %15s | %11s | %10s%n",
                "Algoritma", "Anahtar Uretim", "Ag El Sikisma", "Temel Paket", "Imza Ek");
        System.out.println("-".repeat(88));
        for (AlgorithmSummary s : summaries) {
            System.out.printf(Locale.US, "%-26s | %11.2f ms | %12.2f ms | %9d B | %8d B%n",
                    s.algorithm().getDisplayName(),
                    s.avgKeyGenMs(),
                    s.avgNetworkExchangeMs(),
                    s.baseWireBytes(),
                    s.signatureBytes());
        }
        System.out.println("\nCSV kaydedildi: " + csvPath.toAbsolutePath());
    }
}