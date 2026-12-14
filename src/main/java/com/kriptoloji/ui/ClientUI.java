package com.kriptoloji.ui;

import com.formdev.flatlaf.FlatDarkLaf;
import com.formdev.flatlaf.FlatLaf;
import com.formdev.flatlaf.FlatLightLaf;
import com.kriptoloji.client.NetworkBenchmarkService;
import com.kriptoloji.client.SocketClientBridge;
import com.kriptoloji.crypto.StandardAesEngine;
import com.kriptoloji.crypto.KeyExchangeAlgorithm;
import com.kriptoloji.crypto.ManualAesEngine;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FileDialog;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JToggleButton;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;

public class ClientUI extends JFrame {

    public record HandshakeMetrics(String aesKeyHex, double exchangeTimeMs, int packetSizeBytes) {}

    public interface ClientNetworkBridge {
        HandshakeMetrics connect(
                String host,
                int port,
                String clientName,
                boolean secureMode,
                KeyExchangeAlgorithm algorithm) throws Exception;

        void sendMessage(String message) throws Exception;

        void sendPdf(File pdfFile, byte[] fileBytes) throws Exception;

        void disconnect();
    }

    private final DateTimeFormatter timeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss");

    private JTextField ipField;
    private JTextField portField;
    private JTextField nameField;
    private JComboBox<String> modeCombo;
    private JComboBox<String> algorithmCombo;
    private JComboBox<String> aesEngineCombo;
    private JCheckBox pqcSignatureCheckBox;
    private JTextField activeAlgoField;
    private JPanel algorithmCardPanel;
    private JButton connectButton;
    private JButton benchmarkButton;
    private JToggleButton themeToggleButton;

    private JLabel aesKeyValueLabel;
    private JLabel exchangeTimeLabel;
    private JLabel packetSizeLabel;
    private JLabel ackStatusLabel;

    private JTextArea chatArea;
    private JTextArea packetLogArea;
    private JProgressBar pdfProgressBar;
    private JTextField messageField;
    private JButton tamperTestButton;
    private JButton sendPdfButton;
    private JButton sendMessageButton;

    private ClientNetworkBridge networkBridge;
    private boolean connected = false;

    public ClientUI() {
        super("Kriptoloji Güvenli Haberleşme İstemcisi (Protokol V2)");
        SocketClientBridge bridge = new SocketClientBridge(this);
        bridge.setProgressListener((percent, text) -> SwingUtilities.invokeLater(() -> {
            pdfProgressBar.setValue(percent);
            pdfProgressBar.setString(text);
        }));
        this.networkBridge = bridge;
        initComponents();
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1180, 720);
        setMinimumSize(new Dimension(1020, 620));
        setLocationRelativeTo(null);
    }

    public void setNetworkBridge(ClientNetworkBridge networkBridge) {
        this.networkBridge = networkBridge;
    }

    private void initComponents() {
        setLayout(new BorderLayout(8, 8));
        ((JPanel) getContentPane()).setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel topContainer = new JPanel(new BorderLayout(6, 6));
        topContainer.add(buildConnectionPanel(), BorderLayout.NORTH);
        topContainer.add(buildSummaryPanel(), BorderLayout.SOUTH);
        add(topContainer, BorderLayout.NORTH);

        add(buildCenterPanel(), BorderLayout.CENTER);
        add(buildBottomPanel(), BorderLayout.SOUTH);

        updateSecurityControls();
        setMessagingEnabled(false);
    }

    private JPanel buildConnectionPanel() {
        JPanel wrapper = new JPanel(new GridLayout(2, 1, 4, 4));
        wrapper.setBorder(BorderFactory.createTitledBorder("Bağlantı ve Kriptografik Güvenlik Ayarları"));

        JPanel row1 = new JPanel(new BorderLayout(8, 0));
        JPanel connFields = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        ipField = new JTextField("127.0.0.1", 11);
        portField = new JTextField("5000", 5);
        nameField = new JTextField("Istemci1", 10);

        connFields.add(new JLabel("Sunucu IP:"));
        connFields.add(ipField);
        connFields.add(new JLabel("Port:"));
        connFields.add(portField);
        connFields.add(new JLabel("İstemci Adı:"));
        connFields.add(nameField);

        JPanel rightActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 2));
        themeToggleButton = new JToggleButton("Koyu Tema");
        themeToggleButton.addActionListener(e -> toggleTheme());

        benchmarkButton = new JButton("10'lu Ağ Benchmark (CSV)");
        benchmarkButton.addActionListener(e -> handleRunBenchmark());

        connectButton = new JButton("Bağlan");
        connectButton.setPreferredSize(new Dimension(130, 28));
        connectButton.addActionListener(e -> toggleConnection());

        rightActions.add(themeToggleButton);
        rightActions.add(benchmarkButton);
        rightActions.add(connectButton);

        row1.add(connFields, BorderLayout.WEST);
        row1.add(rightActions, BorderLayout.EAST);

        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        modeCombo = new JComboBox<>(new String[]{"Güvensiz Mod", "Güvenli Mod"});
        modeCombo.setSelectedIndex(1);
        modeCombo.setPreferredSize(new Dimension(135, 28));

        String[] algoNames = Arrays.stream(KeyExchangeAlgorithm.values())
                .map(KeyExchangeAlgorithm::getDisplayName)
                .toArray(String[]::new);
        algorithmCombo = new JComboBox<>(algoNames);
        algorithmCombo.setPreferredSize(new Dimension(215, 28));

        activeAlgoField = new JTextField(18);
        activeAlgoField.setEditable(false);
        activeAlgoField.setEnabled(false);

        algorithmCardPanel = new JPanel(new CardLayout());
        algorithmCardPanel.add(algorithmCombo, "COMBO");
        algorithmCardPanel.add(activeAlgoField, "LOCKED");

        aesEngineCombo = new JComboBox<>(new String[]{"Manuel AES-128", "JCA AES-128"});
        aesEngineCombo.setPreferredSize(new Dimension(145, 28));

        pqcSignatureCheckBox = new JCheckBox("PQC İmza (Dilithium3)", true);

        modeCombo.addActionListener(e -> updateSecurityControls());

        row2.add(new JLabel("Mod:"));
        row2.add(modeCombo);
        row2.add(new JLabel("Anahtar Dağıtımı:"));
        row2.add(algorithmCardPanel);
        row2.add(new JLabel("AES Motoru:"));
        row2.add(aesEngineCombo);
        row2.add(pqcSignatureCheckBox);

        wrapper.add(row1);
        wrapper.add(row2);
        return wrapper;
    }

    private JPanel buildSummaryPanel() {
        JPanel panel = new JPanel(new GridLayout(1, 4, 8, 4));
        panel.setBorder(BorderFactory.createTitledBorder("El Sıkışma, Oturum ve ACK Özeti"));

        aesKeyValueLabel = createMetricLabel("AES-128: -");
        exchangeTimeLabel = createMetricLabel("El Sıkışma: -");
        packetSizeLabel = createMetricLabel("El Sıkışma Paketi: -");
        ackStatusLabel = createMetricLabel("Son ACK: Bekleniyor");

        panel.add(aesKeyValueLabel);
        panel.add(exchangeTimeLabel);
        panel.add(packetSizeLabel);
        panel.add(ackStatusLabel);

        return panel;
    }

    private JLabel createMetricLabel(String text) {
        JLabel label = new JLabel(text);
        label.setFont(new Font(Font.MONOSPACED, Font.BOLD, 12));
        label.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
        return label;
    }

    private JSplitPane buildCenterPanel() {
        chatArea = new JTextArea();
        chatArea.setEditable(false);
        chatArea.setLineWrap(true);
        chatArea.setWrapStyleWord(true);
        chatArea.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 13));
        JScrollPane chatScroll = new JScrollPane(chatArea);
        chatScroll.setBorder(BorderFactory.createTitledBorder("Sohbet ve Dosya Transferi"));

        packetLogArea = new JTextArea();
        packetLogArea.setEditable(false);
        packetLogArea.setLineWrap(true);
        packetLogArea.setWrapStyleWord(true);
        packetLogArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JScrollPane logScroll = new JScrollPane(packetLogArea);
        logScroll.setBorder(BorderFactory.createTitledBorder("Ağ Paketi Önizleme (Şifreli Akış ve ACK Logları)"));

        JSplitPane splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, chatScroll, logScroll);
        splitPane.setResizeWeight(0.54);
        return splitPane;
    }

    private JPanel buildBottomPanel() {
        JPanel container = new JPanel(new BorderLayout(6, 6));
        container.setBorder(BorderFactory.createEmptyBorder(4, 0, 0, 0));

        pdfProgressBar = new JProgressBar(0, 100);
        pdfProgressBar.setValue(0);
        pdfProgressBar.setStringPainted(true);
        pdfProgressBar.setString("PDF Transfer Durumu: Hazır");

        JPanel inputRow = new JPanel(new BorderLayout(8, 0));
        messageField = new JTextField();
        messageField.addActionListener(e -> handleSendMessage());

        tamperTestButton = new JButton("1-Bit Kurcalama Testi");
        tamperTestButton.addActionListener(e -> handleTamperTest());

        sendPdfButton = new JButton("PDF Seç & Gönder");
        sendPdfButton.addActionListener(e -> handleSendPdf());

        sendMessageButton = new JButton("Gönder");
        sendMessageButton.addActionListener(e -> handleSendMessage());

        JPanel buttonGroup = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        buttonGroup.add(tamperTestButton);
        buttonGroup.add(sendPdfButton);
        buttonGroup.add(sendMessageButton);

        inputRow.add(messageField, BorderLayout.CENTER);
        inputRow.add(buttonGroup, BorderLayout.EAST);

        container.add(pdfProgressBar, BorderLayout.NORTH);
        container.add(inputRow, BorderLayout.SOUTH);
        return container;
    }

    private void toggleTheme() {
        try {
            if (themeToggleButton.isSelected()) {
                FlatDarkLaf.setup();
                themeToggleButton.setText("Açık Tema");
            } else {
                FlatLightLaf.setup();
                themeToggleButton.setText("Koyu Tema");
            }
            FlatLaf.updateUI();
        } catch (Exception ignored) {
        }
    }

    private void updateSecurityControls() {
        refreshAlgorithmDisplay(!connected);
    }

    private boolean isSecureMode() {
        return modeCombo.getSelectedIndex() == 1;
    }

    private void toggleConnection() {
        if (connected) {
            disconnect();
            return;
        }

        String host = ipField.getText().trim();
        String clientName = nameField.getText().trim().isEmpty() ? "Istemci1" : nameField.getText().trim();
        int port;
        try {
            port = Integer.parseInt(portField.getText().trim());
        } catch (NumberFormatException ex) {
            JOptionPane.showMessageDialog(this, "Geçerli bir port numarası girin.", "Hata", JOptionPane.ERROR_MESSAGE);
            return;
        }

        boolean secure = isSecureMode();
        KeyExchangeAlgorithm selectedAlgo = KeyExchangeAlgorithm.values()[algorithmCombo.getSelectedIndex()];
        boolean useJca = aesEngineCombo.getSelectedIndex() == 1;
        boolean usePqcSig = pqcSignatureCheckBox.isSelected();

        if (networkBridge instanceof SocketClientBridge bridge) {
            bridge.setAesEngineFactory(useJca ? StandardAesEngine::new : ManualAesEngine::new);
            bridge.setPqcSignatureEnabled(usePqcSig);
        }

        connectButton.setEnabled(false);
        setConnectionControlsEnabled(false);

        SwingWorker<HandshakeMetrics, Void> worker = new SwingWorker<>() {
            @Override
            protected HandshakeMetrics doInBackground() throws Exception {
                return networkBridge.connect(host, port, clientName, secure, selectedAlgo);
            }

            @Override
            protected void done() {
                try {
                    HandshakeMetrics metrics = get();
                    connected = true;
                    connectButton.setText("Bağlantıyı Kes");
                    connectButton.setEnabled(true);
                    setMessagingEnabled(true);

                    String activeName = (networkBridge instanceof SocketClientBridge b && b.getAssignedClientName() != null)
                            ? b.getAssignedClientName()
                            : clientName;

                    aesKeyValueLabel.setText("AES-128: " + metrics.aesKeyHex());
                    exchangeTimeLabel.setText(String.format(Locale.US, "El Sıkışma: %.2f ms", metrics.exchangeTimeMs()));
                    packetSizeLabel.setText("El Sıkışma Paketi: " + metrics.packetSizeBytes() + " B");

                    if (secure) {
                        String engineLabel = useJca ? "JCA AES-128" : "Manuel AES-128";
                        String pqcLabel = usePqcSig ? "Dilithium3 İmza Açık" : "İmzasız";
                        appendChat("Sistem", host + ":" + port + " sunucusuna [" + activeName + "] adıyla GÜVENLİ MOD ("
                                + selectedAlgo.getDisplayName() + " | " + engineLabel + " | " + pqcLabel + ") ile bağlanıldı.");
                        appendPacketLog("HANDSHAKE [" + selectedAlgo.getDisplayName() + "] -> AES-128: "
                                + metrics.aesKeyHex() + " | Toplam Boyut: " + metrics.packetSizeBytes() + " B");
                    } else {
                        appendChat("Sistem", host + ":" + port + " sunucusuna [" + activeName + "] adıyla GÜVENSİZ MOD ile bağlanıldı.");
                        appendPacketLog("BAĞLANTI [GÜVENSİZ MOD] -> Şifreleme devre dışı.");
                    }
                } catch (Exception ex) {
                    connected = false;
                    setConnectionControlsEnabled(true);
                    connectButton.setEnabled(true);
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    JOptionPane.showMessageDialog(
                            ClientUI.this,
                            "Sunucuya bağlanılamadı (" + host + ":" + port + "):\n" + cause.getMessage(),
                            "Bağlantı Hatası",
                            JOptionPane.ERROR_MESSAGE);
                }
            }
        };
        worker.execute();
    }

    private void disconnect() {
        if (networkBridge != null) {
            networkBridge.disconnect();
        }
        connected = false;
        connectButton.setText("Bağlan");
        setConnectionControlsEnabled(true);
        setMessagingEnabled(false);
        updateAckStatus(false, "Bağlantı kesildi");
        appendChat("Sistem", "Bağlantı sonlandırıldı.");
    }

    public void onRemoteDisconnected() {
        SwingUtilities.invokeLater(() -> {
            if (connected) {
                connected = false;
                connectButton.setText("Bağlan");
                setConnectionControlsEnabled(true);
                setMessagingEnabled(false);
                updateAckStatus(false, "Sunucu bağlantısı kesildi");
                appendChat("Sistem", "Sunucu bağlantısı kesildi.");
            }
        });
    }

    private void handleSendMessage() {
        String text = messageField.getText().trim();
        if (text.isEmpty() || !connected) {
            return;
        }

        try {
            networkBridge.sendMessage(text);
            appendChat("Ben", text);
            messageField.setText("");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Mesaj gönderilemedi: " + ex.getMessage(), "Hata", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void handleTamperTest() {
        if (!connected) {
            return;
        }
        if (!isSecureMode()) {
            JOptionPane.showMessageDialog(
                    this,
                    "1-Bit Kurcalama Testi yalnızca Güvenli Mod'da HMAC bütünlük reddini göstermek için kullanılır.",
                    "Bilgi",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        if (networkBridge instanceof SocketClientBridge bridge) {
            bridge.setTamperNextPacket(true);
        }

        String text = messageField.getText().trim();
        if (text.isEmpty()) {
            text = "1-Bit Kurcalama Test Paketi";
        } else {
            messageField.setText("");
        }

        try {
            networkBridge.sendMessage(text);
            appendChat("Ben [KURCALAMA TESTİ]", text + " (1 bit bozularak gönderildi)");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Kurcalama testi gönderilemedi: " + ex.getMessage(), "Hata", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void handleSendPdf() {
        if (!connected) {
            return;
        }

        FileDialog dialog = new FileDialog(this, "Gönderilecek PDF Dosyasını Seçin", FileDialog.LOAD);
        dialog.setFilenameFilter((dir, name) -> name.toLowerCase(Locale.ROOT).endsWith(".pdf"));
        dialog.setFile("*.pdf");
        dialog.setVisible(true);

        String selectedFile = dialog.getFile();
        String selectedDir = dialog.getDirectory();
        if (selectedFile == null || selectedDir == null) {
            return;
        }

        File pdfFile = new File(selectedDir, selectedFile);
        if (!pdfFile.getName().toLowerCase(Locale.ROOT).endsWith(".pdf")) {
            JOptionPane.showMessageDialog(this, "Lütfen yalnızca .pdf uzantılı bir dosya seçin.", "Geçersiz Dosya", JOptionPane.WARNING_MESSAGE);
            return;
        }

        sendPdfButton.setEnabled(false);
        pdfProgressBar.setValue(0);
        pdfProgressBar.setString("PDF okunuyor: " + pdfFile.getName());

        SwingWorker<byte[], Void> worker = new SwingWorker<>() {
            @Override
            protected byte[] doInBackground() throws Exception {
                byte[] fileBytes = Files.readAllBytes(pdfFile.toPath());
                networkBridge.sendPdf(pdfFile, fileBytes);
                return fileBytes;
            }

            @Override
            protected void done() {
                sendPdfButton.setEnabled(connected);
                try {
                    byte[] fileBytes = get();
                    appendChat("Ben [PDF]", pdfFile.getName() + " (" + fileBytes.length + " byte) gönderildi.");
                } catch (Exception ex) {
                    pdfProgressBar.setString("PDF gönderimi başarısız");
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    JOptionPane.showMessageDialog(ClientUI.this, "PDF gönderilemedi: " + cause.getMessage(), "Hata", JOptionPane.ERROR_MESSAGE);
                }
            }
        };
        worker.execute();
    }

    private void handleRunBenchmark() {
        String host = ipField.getText().trim();
        int port;
        try {
            port = Integer.parseInt(portField.getText().trim());
        } catch (NumberFormatException ex) {
            JOptionPane.showMessageDialog(this, "Geçerli bir port numarası girin.", "Hata", JOptionPane.ERROR_MESSAGE);
            return;
        }

        benchmarkButton.setEnabled(false);
        benchmarkButton.setText("Benchmark Çalışıyor...");
        Path csvPath = Paths.get("benchmark_results.csv");
        appendPacketLog("BENCHMARK -> " + host + ":" + port + " üzerinde 4 algoritma için 1 ısınma + 10 ölçüm turu başlatıldı...");

        SwingWorker<List<NetworkBenchmarkService.AlgorithmSummary>, Void> worker = new SwingWorker<>() {
            @Override
            protected List<NetworkBenchmarkService.AlgorithmSummary> doInBackground() throws Exception {
                return NetworkBenchmarkService.runBenchmarkToCsv(host, port, 10, csvPath);
            }

            @Override
            protected void done() {
                benchmarkButton.setEnabled(true);
                benchmarkButton.setText("10'lu Ağ Benchmark (CSV)");
                try {
                    List<NetworkBenchmarkService.AlgorithmSummary> summaries = get();
                    appendPacketLog("=== 10'LU GERÇEK AĞ BENCHMARK SONUÇLARI (CSV: " + csvPath.toAbsolutePath() + ") ===");
                    for (NetworkBenchmarkService.AlgorithmSummary s : summaries) {
                        appendPacketLog(String.format(
                                Locale.US,
                                "%-24s | Üretim: %6.2f ms | Ağ El Sıkışma: %6.2f ms | Temel: %4d B | İmza: %4d B | Toplam: %4d B",
                                s.algorithm().getDisplayName(),
                                s.avgKeyGenMs(),
                                s.avgNetworkExchangeMs(),
                                s.baseWireBytes(),
                                s.signatureBytes(),
                                s.baseWireBytes() + s.signatureBytes()));
                    }
                    JOptionPane.showMessageDialog(
                            ClientUI.this,
                            "10'lu ağ benchmark testi tamamlandı.\nCSV dosyası kaydedildi:\n" + csvPath.toAbsolutePath(),
                            "Benchmark Tamamlandı",
                            JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    appendPacketLog("BENCHMARK HATA -> " + cause.getMessage());
                    JOptionPane.showMessageDialog(
                            ClientUI.this,
                            "Benchmark çalıştırılamadı (Sunucunun açık olduğundan emin olun):\n" + cause.getMessage(),
                            "Benchmark Hatası",
                            JOptionPane.ERROR_MESSAGE);
                }
            }
        };
        worker.execute();
    }

    public void updateAckStatus(boolean success, String detail) {
        SwingUtilities.invokeLater(() -> {
            String ts = LocalTime.now().format(timeFormatter);
            if (success) {
                ackStatusLabel.setForeground(new Color(25, 135, 84));
                ackStatusLabel.setText("Son ACK [✓ " + ts + "]: " + detail);
            } else {
                ackStatusLabel.setForeground(new Color(220, 53, 69));
                ackStatusLabel.setText("Son ACK [✗ " + ts + "]: " + detail);
            }
        });
    }

    public void appendIncomingMessage(String sender, String message) {
        SwingUtilities.invokeLater(() -> appendChat(sender, message));
    }

    public void appendPacketLog(String log) {
        SwingUtilities.invokeLater(() -> {
            String ts = LocalTime.now().format(timeFormatter);
            packetLogArea.append("[" + ts + "] " + log + "\n");
            packetLogArea.setCaretPosition(packetLogArea.getDocument().getLength());
        });
    }

    private void appendChat(String sender, String message) {
        String ts = LocalTime.now().format(timeFormatter);
        chatArea.append("[" + ts + "] " + sender + ": " + message + "\n");
        chatArea.setCaretPosition(chatArea.getDocument().getLength());
    }

    private void setConnectionControlsEnabled(boolean enabled) {
        ipField.setEnabled(enabled);
        portField.setEnabled(enabled);
        nameField.setEnabled(enabled);
        modeCombo.setEnabled(enabled);
        aesEngineCombo.setEnabled(enabled && isSecureMode());
        pqcSignatureCheckBox.setEnabled(enabled && isSecureMode());
        refreshAlgorithmDisplay(enabled);
    }

    private void refreshAlgorithmDisplay(boolean controlsEnabled) {
        boolean secure = isSecureMode();
        if (aesEngineCombo != null) {
            aesEngineCombo.setEnabled(controlsEnabled && secure);
        }
        if (pqcSignatureCheckBox != null) {
            pqcSignatureCheckBox.setEnabled(controlsEnabled && secure);
        }
        CardLayout cl = (CardLayout) algorithmCardPanel.getLayout();
        if (controlsEnabled && secure) {
            algorithmCombo.setEnabled(true);
            cl.show(algorithmCardPanel, "COMBO");
        } else {
            activeAlgoField.setText(secure ? (String) algorithmCombo.getSelectedItem() : "Devre Dışı");
            cl.show(algorithmCardPanel, "LOCKED");
        }
    }

    private void setMessagingEnabled(boolean enabled) {
        messageField.setEnabled(enabled);
        sendMessageButton.setEnabled(enabled);
        sendPdfButton.setEnabled(enabled);
        tamperTestButton.setEnabled(enabled && isSecureMode());
    }

    public static void main(String[] args) {
        try {
            FlatLightLaf.setup();
        } catch (Exception ignored) {
        }
        SwingUtilities.invokeLater(() -> new ClientUI().setVisible(true));
    }
}