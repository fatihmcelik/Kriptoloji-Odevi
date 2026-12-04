package com.kriptoloji.ui;

import com.kriptoloji.client.SocketClientBridge;
import com.kriptoloji.crypto.KeyExchangeAlgorithm;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.io.File;
import java.nio.file.Files;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Locale;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.UIManager;
import javax.swing.filechooser.FileNameExtensionFilter;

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
    private JTextField activeAlgoField;
    private JPanel algorithmCardPanel;
    private JButton connectButton;

    private JLabel aesKeyValueLabel;
    private JLabel exchangeTimeLabel;
    private JLabel packetSizeLabel;

    private JTextArea chatArea;
    private JTextArea packetLogArea;
    private JTextField messageField;
    private JButton sendMessageButton;
    private JButton sendPdfButton;

    private ClientNetworkBridge networkBridge;
    private boolean connected = false;

    public ClientUI() {
        super("Kriptoloji Güvenli Haberleşme İstemcisi");
        this.networkBridge = new SocketClientBridge(this);
        initComponents();
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1120, 660);
        setMinimumSize(new Dimension(960, 560));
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
        JPanel wrapper = new JPanel(new BorderLayout(8, 0));
        wrapper.setBorder(BorderFactory.createTitledBorder("Bağlantı ve Güvenlik Ayarları"));

        JPanel fieldsPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 4));
        ipField = new JTextField("127.0.0.1", 8);
        portField = new JTextField("5000", 4);
        nameField = new JTextField("Istemci1", 7);
        modeCombo = new JComboBox<>(new String[]{"Güvensiz Mod", "Güvenli Mod"});
        modeCombo.setSelectedIndex(1);

        String[] algoNames = Arrays.stream(KeyExchangeAlgorithm.values())
                .map(KeyExchangeAlgorithm::getDisplayName)
                .toArray(String[]::new);
        algorithmCombo = new JComboBox<>(algoNames);

        activeAlgoField = new JTextField(16);
        activeAlgoField.setEditable(false);
        activeAlgoField.setEnabled(false);

        algorithmCardPanel = new JPanel(new CardLayout());
        algorithmCardPanel.add(algorithmCombo, "COMBO");
        algorithmCardPanel.add(activeAlgoField, "LOCKED");

        modeCombo.addActionListener(e -> updateSecurityControls());

        fieldsPanel.add(new JLabel("IP:"));
        fieldsPanel.add(ipField);
        fieldsPanel.add(new JLabel("Port:"));
        fieldsPanel.add(portField);
        fieldsPanel.add(new JLabel("Ad:"));
        fieldsPanel.add(nameField);
        fieldsPanel.add(new JLabel("Mod:"));
        fieldsPanel.add(modeCombo);
        fieldsPanel.add(new JLabel("Algoritma:"));
        fieldsPanel.add(algorithmCardPanel);

        connectButton = new JButton("Bağlan");
        connectButton.addActionListener(e -> toggleConnection());

        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 4));
        buttonPanel.add(connectButton);

        wrapper.add(fieldsPanel, BorderLayout.CENTER);
        wrapper.add(buttonPanel, BorderLayout.EAST);

        return wrapper;
    }

    private JPanel buildSummaryPanel() {
        JPanel panel = new JPanel(new GridLayout(1, 3, 10, 4));
        panel.setBorder(BorderFactory.createTitledBorder("El Sıkışma ve Oturum Özeti"));

        aesKeyValueLabel = createMetricLabel("AES-128 Anahtarı: -");
        exchangeTimeLabel = createMetricLabel("El Sıkışma Süresi: -");
        packetSizeLabel = createMetricLabel("Toplam El Sıkışma Paketi: -");

        panel.add(aesKeyValueLabel);
        panel.add(exchangeTimeLabel);
        panel.add(packetSizeLabel);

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
        packetLogArea.setBackground(new Color(248, 249, 250));
        JScrollPane logScroll = new JScrollPane(packetLogArea);
        logScroll.setBorder(BorderFactory.createTitledBorder("Ağ Paketi Önizleme (Gerçek Şifreli Akış)"));

        JSplitPane splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, chatScroll, logScroll);
        splitPane.setResizeWeight(0.55);
        return splitPane;
    }

    private JPanel buildBottomPanel() {
        JPanel panel = new JPanel(new BorderLayout(8, 0));
        panel.setBorder(BorderFactory.createEmptyBorder(4, 0, 0, 0));

        messageField = new JTextField();
        messageField.addActionListener(e -> handleSendMessage());

        sendPdfButton = new JButton("PDF Seç & Gönder");
        sendPdfButton.addActionListener(e -> handleSendPdf());

        sendMessageButton = new JButton("Gönder");
        sendMessageButton.addActionListener(e -> handleSendMessage());

        JPanel buttonGroup = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        buttonGroup.add(sendPdfButton);
        buttonGroup.add(sendMessageButton);

        panel.add(messageField, BorderLayout.CENTER);
        panel.add(buttonGroup, BorderLayout.EAST);

        return panel;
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

                    aesKeyValueLabel.setText("AES-128: " + metrics.aesKeyHex());
                    exchangeTimeLabel.setText(String.format(Locale.US, "El Sıkışma Süresi: %.2f ms", metrics.exchangeTimeMs()));
                    packetSizeLabel.setText("Toplam Paket: " + metrics.packetSizeBytes() + " B");

                    if (secure) {
                        appendChat("Sistem", host + ":" + port + " sunucusuna [" + clientName + "] adıyla GÜVENLİ MOD ("
                                + selectedAlgo.getDisplayName() + ") ile bağlanıldı.");
                        appendPacketLog("HANDSHAKE [" + selectedAlgo.getDisplayName() + "] -> AES-128: "
                                + metrics.aesKeyHex() + " | Toplam Boyut: " + metrics.packetSizeBytes() + " B");
                    } else {
                        appendChat("Sistem", host + ":" + port + " sunucusuna [" + clientName + "] adıyla GÜVENSİZ MOD ile bağlanıldı.");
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
        appendChat("Sistem", "Bağlantı sonlandırıldı.");
    }

    public void onRemoteDisconnected() {
        SwingUtilities.invokeLater(() -> {
            if (connected) {
                connected = false;
                connectButton.setText("Bağlan");
                setConnectionControlsEnabled(true);
                setMessagingEnabled(false);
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

    private void handleSendPdf() {
        if (!connected) {
            return;
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Gönderilecek PDF Dosyasını Seçin");
        chooser.setFileFilter(new FileNameExtensionFilter("PDF Dosyaları (*.pdf)", "pdf"));
        chooser.setAcceptAllFileFilterUsed(false);

        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File pdfFile = chooser.getSelectedFile();
        try {
            byte[] fileBytes = Files.readAllBytes(pdfFile.toPath());
            networkBridge.sendPdf(pdfFile, fileBytes);
            appendChat("Ben [PDF]", pdfFile.getName() + " (" + fileBytes.length + " byte) gönderildi.");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "PDF gönderilemedi: " + ex.getMessage(), "Hata", JOptionPane.ERROR_MESSAGE);
        }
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
        refreshAlgorithmDisplay(enabled);
    }

    private void refreshAlgorithmDisplay(boolean controlsEnabled) {
        boolean secure = isSecureMode();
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
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
        }
        SwingUtilities.invokeLater(() -> new ClientUI().setVisible(true));
    }
}