/**
 * Copyright (c) 2023 Eurotech and/or its affiliates and others
 *
 * This program and the accompanying materials are made
 * available under the terms of the Eclipse Public License 2.0
 * which is available at https://www.eclipse.org/legal/epl-2.0/
 *
 * SPDX-License-Identifier: EPL-2.0
 *
 * Contributors:
 *  Eurotech
 */
package org.eclipse.kura.internal.driver.opcua.auth;

import static org.eclipse.milo.opcua.stack.core.util.validation.CertificateValidationUtil.buildTrustedCertPath;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import javax.security.auth.x500.X500Principal;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.eclipse.milo.opcua.stack.core.StatusCodes;
import org.eclipse.milo.opcua.stack.core.UaException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ServerCrlValidatorTest {

    @TempDir
    Path directory;

    @Test
    void readsTheCurrentSignedListOnEachValidation() throws Exception {
        Instant now = Instant.now();
        var keys = KeyPairGenerator.getInstance("RSA");
        var ca = keys.generateKeyPair();
        var name = new X500Principal("CN=CRL test CA");
        var root = cert(now, name, name, ca, ca, 1, true);
        var leaf = cert(now, new X500Principal("CN=CRL test server"), name, keys.generateKeyPair(), ca, 2, false);
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry("ca", root);
        store.setCertificateEntry("peer", leaf);
        var file = this.directory.resolve("server.crl");
        var validator = new ServerCrlValidator((chain, uri, hosts) -> {}, new TrustListManagerImpl(store), file);
        var chain = List.of(leaf, root);

        assertThrows(UaException.class, () -> validator.validateCertificateChain(chain, null, null));
        var crl = new X509v2CRLBuilder(new X500Name(name.getName()), Date.from(now.minusSeconds(30)));
        crl.setNextUpdate(Date.from(now.plusSeconds(900)));
        var signer = new JcaContentSignerBuilder("SHA256withRSA");
        Files.writeString(file, "incomplete CRL");
        assertThrows(UaException.class, () -> validator.validateCertificateChain(chain, null, null));
        Files.write(file, crl.build(signer.build(keys.generateKeyPair().getPrivate())).getEncoded());
        assertThrows(UaException.class, () -> validator.validateCertificateChain(chain, null, null));
        Files.write(file, crl.build(signer.build(ca.getPrivate())).getEncoded());
        validator.validateCertificateChain(chain, null, null);
        crl.addCRLEntry(leaf.getSerialNumber(), Date.from(now.minusSeconds(5)), 1);
        Files.write(file, crl.build(signer.build(ca.getPrivate())).getEncoded());
        var failure = assertThrows(UaException.class, () -> validator.validateCertificateChain(chain, null, null));
        assertEquals(StatusCodes.Bad_CertificateRevoked, failure.getStatusCode().getValue());
    }

    @Test
    void localIdentityIntermediatesCannotGrantTrust() throws Exception {
        Instant now = Instant.now();
        var keys = KeyPairGenerator.getInstance("RSA");
        var rootKey = keys.generateKeyPair();
        var intermediateKey = keys.generateKeyPair();
        var rootName = new X500Principal("CN=Root");
        var issuerName = new X500Principal("CN=Intermediate");
        var root = cert(now, rootName, rootName, rootKey, rootKey, 1, true);
        var intermediate = cert(now, issuerName, rootName, intermediateKey, rootKey, 2, true);
        var leaf = cert(now, new X500Principal("CN=Peer"), issuerName, keys.generateKeyPair(), intermediateKey, 3, false);
        var other = cert(now, new X500Principal("CN=Other"), issuerName, keys.generateKeyPair(), intermediateKey, 4, false);
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry("peer", leaf);
        var trust = new TrustListManagerImpl(store);
        trust.addIntermediateIssuers(new X509Certificate[] {other, intermediate, root});
        assertEquals(List.of(leaf), trust.getTrustedCertificates());
        assertEquals(List.of(intermediate), trust.getIssuerCertificates());
        assertThrows(UaException.class, () -> buildTrustedCertPath(List.of(leaf),
                trust.getTrustedCertificates(), trust.getIssuerCertificates()));
        trust.addIssuerCertificate(root);
        buildTrustedCertPath(List.of(leaf), trust.getTrustedCertificates(), trust.getIssuerCertificates());
        assertThrows(UaException.class, () -> buildTrustedCertPath(List.of(other),
                trust.getTrustedCertificates(), trust.getIssuerCertificates()));
    }

    private static X509Certificate cert(Instant now, X500Principal subject, X500Principal issuer, KeyPair pair,
            KeyPair signer, int serial, boolean ca) throws Exception {
        var builder = new JcaX509v3CertificateBuilder(issuer, BigInteger.valueOf(serial),
                Date.from(now.minusSeconds(60)), Date.from(now.plusSeconds(3600)), subject, pair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        builder.addExtension(Extension.keyUsage, true,
                new KeyUsage(ca ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature));
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(signer.getPrivate())));
    }
}
