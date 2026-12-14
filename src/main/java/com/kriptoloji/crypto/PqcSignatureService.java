package com.kriptoloji.crypto;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.jcajce.spec.DilithiumParameterSpec;

public final class PqcSignatureService {

    private static final String PUB_RESOURCE = "/server_dilithium.pub";
    private static final String PRIV_RESOURCE = "/server_dilithium.key";

    private static volatile PublicKey cachedPublicKey;
    private static volatile PrivateKey cachedPrivateKey;

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private PqcSignatureService() {}

    public static byte[] sign(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Imzalanacak veri bos olamaz.");
        }
        try {
            PrivateKey privateKey = getServerPrivateKey();
            Signature signature = Signature.getInstance("Dilithium", BouncyCastleProvider.PROVIDER_NAME);
            signature.initSign(privateKey, new SecureRandom());
            signature.update(data);
            return signature.sign();
        } catch (Exception e) {
            throw new IllegalStateException("Dilithium3 imzalama hatasi: " + e.getMessage(), e);
        }
    }

    public static boolean verify(byte[] data, byte[] signatureBytes) {
        if (data == null || signatureBytes == null || signatureBytes.length == 0) {
            return false;
        }
        try {
            PublicKey publicKey = getPinnedPublicKey();
            Signature signature = Signature.getInstance("Dilithium", BouncyCastleProvider.PROVIDER_NAME);
            signature.initVerify(publicKey);
            signature.update(data);
            return signature.verify(signatureBytes);
        } catch (Exception e) {
            return false;
        }
    }

    public static byte[] getPinnedPublicKeyBytes() {
        return readResourceBytes(PUB_RESOURCE);
    }

    private static PublicKey getPinnedPublicKey() throws Exception {
        if (cachedPublicKey == null) {
            synchronized (PqcSignatureService.class) {
                if (cachedPublicKey == null) {
                    byte[] pubBytes = readResourceBytes(PUB_RESOURCE);
                    KeyFactory kf = KeyFactory.getInstance("Dilithium", BouncyCastleProvider.PROVIDER_NAME);
                    cachedPublicKey = kf.generatePublic(new X509EncodedKeySpec(pubBytes));
                }
            }
        }
        return cachedPublicKey;
    }

    private static PrivateKey getServerPrivateKey() throws Exception {
        if (cachedPrivateKey == null) {
            synchronized (PqcSignatureService.class) {
                if (cachedPrivateKey == null) {
                    byte[] privBytes = readResourceBytes(PRIV_RESOURCE);
                    KeyFactory kf = KeyFactory.getInstance("Dilithium", BouncyCastleProvider.PROVIDER_NAME);
                    cachedPrivateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(privBytes));
                }
            }
        }
        return cachedPrivateKey;
    }

    private static byte[] readResourceBytes(String resourcePath) {
        try (InputStream is = PqcSignatureService.class.getResourceAsStream(resourcePath)) {
            if (is == null) {
                throw new IllegalStateException("Kaynak dosyasi bulunamadi: " + resourcePath);
            }
            return is.readAllBytes();
        } catch (Exception e) {
            throw new IllegalStateException("Kaynak okunamadi (" + resourcePath + "): " + e.getMessage(), e);
        }
    }

    public static void main(String[] args) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Dilithium", BouncyCastleProvider.PROVIDER_NAME);
        kpg.initialize(DilithiumParameterSpec.dilithium3, new SecureRandom());
        KeyPair keyPair = kpg.generateKeyPair();

        Path resourcesDir = Paths.get("src", "main", "resources");
        Files.createDirectories(resourcesDir);

        Path pubPath = resourcesDir.resolve("server_dilithium.pub");
        Path privPath = resourcesDir.resolve("server_dilithium.key");

        Files.write(pubPath, keyPair.getPublic().getEncoded());
        Files.write(privPath, keyPair.getPrivate().getEncoded());

        System.out.println("Dilithium3 sabit anahtar cifti uretildi:");
        System.out.println("Public Key  (" + keyPair.getPublic().getEncoded().length + " B) -> " + pubPath.toAbsolutePath());
        System.out.println("Private Key (" + keyPair.getPrivate().getEncoded().length + " B) -> " + privPath.toAbsolutePath());
    }
}