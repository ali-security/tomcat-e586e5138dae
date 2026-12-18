/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.core.AprLifecycleListener;
import org.apache.catalina.core.StandardServer;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.jni.Library;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.codec.binary.Base64;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;

/**
 * Tests that a CRL configured on a connector is applied by the NIO/NIO2 TLS
 * implementations regardless of whether the server certificate is provided via
 * a key store or via PEM files.
 * <p>
 * The OpenSSL implementation used to configure the CRL only when the server
 * certificate and key were supplied as PEM files, so with a key store the CRL
 * was silently dropped and revoked client certificates that OpenSSL verified
 * were accepted.
 * <p>
 * The client certificates and CRL used here are issued by a dedicated test CA,
 * see keystore-info.txt.
 */
@RunWith(Parameterized.class)
public class TestCrlSupport extends TomcatBaseTest {

    private static final String SSL_DIR = "test/org/apache/tomcat/util/net/";

    private static final String SERVER_JKS = SSL_DIR + "localhost.jks";
    private static final String SERVER_CERT_PEM = SSL_DIR + "localhost-cert.pem";
    private static final String SERVER_KEY_PEM = SSL_DIR + "localhost-key.pem";

    private static final String CRL_CA_CERT_PEM = SSL_DIR + "crl-ca-cert.pem";
    private static final String CRL_PEM = SSL_DIR + "crl-ca-crl.pem";
    private static final String CLIENT_VALID_PEM = SSL_DIR + "user-crl-valid.pem";
    private static final String CLIENT_REVOKED_PEM = SSL_DIR + "user-crl-revoked.pem";

    private static final String CLIENT_KEY_PASS = "changeit";

    private static final String KEYSTORE = "KEYSTORE";
    private static final String PEM = "PEM";

    private static final String JSSE_IMPLEMENTATION =
            "org.apache.tomcat.util.net.jsse.JSSEImplementation";
    private static final String OPENSSL_IMPLEMENTATION =
            "org.apache.tomcat.util.net.openssl.OpenSSLImplementation";

    @Parameters(name = "{0} with OpenSSL trust {2}, server certificate from {3}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        parameterSets.add(new Object[] { "JSSE", JSSE_IMPLEMENTATION, Boolean.FALSE, KEYSTORE });
        parameterSets.add(new Object[] { "JSSE", JSSE_IMPLEMENTATION, Boolean.FALSE, PEM });
        /*
         * With the server certificate in a key store, the OpenSSL
         * implementation verifies client certificates either with the trust
         * store (via JSSE) or, when no trust store is configured, with
         * OpenSSL. caCertificateFile/caCertificatePath are only applied to
         * PEM based configurations so there is no OpenSSL trust + key store
         * combination to test here.
         */
        parameterSets.add(new Object[] { "OpenSSL", OPENSSL_IMPLEMENTATION, Boolean.FALSE, KEYSTORE });
        parameterSets.add(new Object[] { "OpenSSL", OPENSSL_IMPLEMENTATION, Boolean.TRUE, PEM });
        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public String sslImplementationName;

    @Parameter(2)
    public boolean useOpenSSLTrust;

    @Parameter(3)
    public String serverCertificateStore;


    @Override
    public void setUp() throws Exception {
        super.setUp();

        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();

        Assume.assumeFalse("The APR connector does not use the NIO/NIO2 TLS implementations tested here",
                connector.getProtocolHandlerClassName().contains("Apr"));

        if (OPENSSL_IMPLEMENTATION.equals(sslImplementationName)) {
            AprLifecycleListener listener = new AprLifecycleListener();
            listener.setSSLRandomSeed("/dev/urandom");
            StandardServer server = (StandardServer) tomcat.getServer();
            server.addLifecycleListener(listener);
            Assume.assumeTrue("Tomcat Native is not available", AprLifecycleListener.isAprAvailable());
            if (useOpenSSLTrust) {
                /*
                 * Tomcat Native 1.2.6 to 1.2.16 load the CRL but never use it
                 * when OpenSSL verifies the client certificate (BZ 62094,
                 * fixed in 1.2.17).
                 */
                Assume.assumeTrue("Tomcat Native " + Library.TCN_MAJOR_VERSION + "." +
                        Library.TCN_MINOR_VERSION + "." + Library.TCN_PATCH_VERSION +
                        " does not apply CRLs when OpenSSL verifies certificates (BZ 62094)",
                        isOpenSSLCrlCheckSupported());
            }
        }
        Assert.assertTrue(connector.setProperty("sslImplementationName", sslImplementationName));

        connector.setSecure(true);
        Assert.assertTrue(connector.setProperty("SSLEnabled", "true"));

        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        connector.addSslHostConfig(sslHostConfig);

        sslHostConfig.setSslProtocol("tls");
        sslHostConfig.setCertificateVerification("required");

        // Server certificate (issued by the standard test CA)
        if (KEYSTORE.equals(serverCertificateStore)) {
            certificate.setCertificateKeystoreFile(new File(SERVER_JKS).getAbsolutePath());
        } else {
            certificate.setCertificateFile(new File(SERVER_CERT_PEM).getAbsolutePath());
            certificate.setCertificateKeyFile(new File(SERVER_KEY_PEM).getAbsolutePath());
        }

        // Client certificate trust (the CRL test CA)
        if (useOpenSSLTrust) {
            sslHostConfig.setCaCertificateFile(new File(CRL_CA_CERT_PEM).getAbsolutePath());
        } else {
            KeyStore trustStore = KeyStore.getInstance("JKS");
            trustStore.load(null, null);
            trustStore.setCertificateEntry("ca", readPem(CRL_CA_CERT_PEM).certificates.get(0));
            sslHostConfig.setTrustStore(trustStore);
        }

        // The CRL revokes the user-crl-revoked certificate
        sslHostConfig.setCertificateRevocationListFile(new File(CRL_PEM).getAbsolutePath());

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "simple", new TesterSupport.SimpleServlet());
        ctx.addServletMappingDecoded("/", "simple");
    }


    /*
     * Control for testRevokedClientCertificateIsRejected(). A client
     * certificate that is not revoked must be accepted.
     */
    @Test
    public void testValidClientCertificateIsAccepted() throws Exception {
        configureClient(CLIENT_VALID_PEM);

        startAndCheckConnector();

        ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
        Assert.assertEquals("OK", res.toString());
    }


    /*
     * A client certificate listed in the configured CRL must be rejected,
     * also when the server certificate is provided via a key store.
     */
    @Test
    public void testRevokedClientCertificateIsRejected() throws Exception {
        configureClient(CLIENT_REVOKED_PEM);

        startAndCheckConnector();

        ByteChunk res = null;
        try {
            res = getUrl("https://localhost:" + getPort() + "/");
        } catch (IOException expected) {
            // Expected. The TLS handshake failed as the client certificate
            // has been revoked.
        }
        Assert.assertNull("Revoked client certificate was accepted", res);
    }


    private void startAndCheckConnector() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        tomcat.start();
        // Make sure a rejected connection is not caused by a connector that
        // failed to start
        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
        if (OPENSSL_IMPLEMENTATION.equals(sslImplementationName)) {
            // Ensure the OpenSSL context was successfully initialised
            Long openSslContext = tomcat.getConnector().findSslHostConfigs()[0].getOpenSslContext();
            Assert.assertNotNull(openSslContext);
            Assert.assertNotEquals(0, openSslContext.longValue());
        }
    }


    private static boolean isOpenSSLCrlCheckSupported() {
        int version = Library.TCN_MAJOR_VERSION * 10000 +
                Library.TCN_MINOR_VERSION * 100 + Library.TCN_PATCH_VERSION;
        return version >= 10217;
    }


    private static void configureClient(String clientPem) throws Exception {
        PemContent pem = readPem(clientPem);
        KeyStore keyStore = KeyStore.getInstance("JKS");
        keyStore.load(null, null);
        keyStore.setKeyEntry("client", pem.privateKey, CLIENT_KEY_PASS.toCharArray(),
                pem.certificates.toArray(new Certificate[0]));
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, CLIENT_KEY_PASS.toCharArray());

        SSLContext sc = SSLContext.getInstance(Constants.SSL_PROTO_TLSv1_2);
        sc.init(kmf.getKeyManagers(), TesterSupport.getTrustManagers(), null);
        HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
    }


    /*
     * Minimal reader for the unencrypted PEM test files (X.509 certificates and
     * a PKCS#8 RSA private key).
     */
    private static PemContent readPem(String path) throws Exception {
        PemContent result = new PemContent();
        CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
        try (BufferedReader in = new BufferedReader(new InputStreamReader(
                new FileInputStream(path), StandardCharsets.US_ASCII))) {
            String type = null;
            StringBuilder content = null;
            String line;
            while ((line = in.readLine()) != null) {
                if (line.startsWith("-----BEGIN ")) {
                    type = line.substring("-----BEGIN ".length(), line.length() - 5).trim();
                    content = new StringBuilder();
                } else if (line.startsWith("-----END ")) {
                    byte[] der = Base64.decodeBase64(content.toString());
                    if ("CERTIFICATE".equals(type)) {
                        result.certificates.add((X509Certificate) certificateFactory.generateCertificate(
                                new ByteArrayInputStream(der)));
                    } else if ("PRIVATE KEY".equals(type)) {
                        result.privateKey = KeyFactory.getInstance("RSA").generatePrivate(
                                new PKCS8EncodedKeySpec(der));
                    }
                    type = null;
                    content = null;
                } else if (content != null) {
                    content.append(line.trim());
                }
            }
        }
        return result;
    }


    private static class PemContent {
        private final List<X509Certificate> certificates = new ArrayList<>();
        private PrivateKey privateKey;
    }
}
