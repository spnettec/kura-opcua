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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Set;

import org.eclipse.milo.opcua.stack.core.StatusCodes;
import org.eclipse.milo.opcua.stack.core.UaException;
import org.eclipse.milo.opcua.stack.core.security.CertificateValidator;
import org.eclipse.milo.opcua.stack.core.security.TrustListManager;
import org.eclipse.milo.opcua.stack.core.util.validation.CertificateValidationUtil;

/** Apply the configured issuer CRLs to the same trusted path Milo validates. */
final class ServerCrlValidator implements CertificateValidator {

    private final CertificateValidator validator;
    private final TrustListManager trust;
    private final Path crlFile;

    ServerCrlValidator(CertificateValidator validator, TrustListManager trust, Path crlFile) {
        if (!crlFile.isAbsolute()) {
            throw new IllegalArgumentException("OPC UA server CRL path must be absolute");
        }
        this.validator = validator;
        this.trust = trust;
        this.crlFile = crlFile;
    }

    @Override
    public void validateCertificateChain(List<X509Certificate> chain, String applicationUri, String[] hostnames)
            throws UaException {
        this.validator.validateCertificateChain(chain, applicationUri, hostnames);
        var path = CertificateValidationUtil.buildTrustedCertPath(chain, this.trust.getTrustedCertificates(),
                this.trust.getIssuerCertificates());
        try {
            if (path.getCertPath().getCertificates().isEmpty()
                    || chain.get(0).equals(path.getTrustAnchor().getTrustedCert())
                    || path.getTrustAnchor().getTrustedCert().getBasicConstraints() < 0) {
                throw new CertificateException("OPC UA server CRLs require a CA-issued server certificate");
            }
            if (!Files.isRegularFile(this.crlFile)) {
                throw new IOException("OPC UA server CRL file is unavailable");
            }
            try (var input = Files.newInputStream(this.crlFile)) {
                var crls = CertificateFactory.getInstance("X.509").generateCRLs(input);
                if (crls.isEmpty()) {
                    throw new CertificateException("OPC UA server CRL file is empty");
                }
                var parameters = new PKIXParameters(Set.of(path.getTrustAnchor()));
                parameters.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(crls)));
                var pkix = CertPathValidator.getInstance("PKIX");
                var checker = (PKIXRevocationChecker) pkix.getRevocationChecker();
                checker.setOptions(Set.of(PKIXRevocationChecker.Option.PREFER_CRLS,
                        PKIXRevocationChecker.Option.NO_FALLBACK));
                parameters.addCertPathChecker(checker);
                pkix.validate(path.getCertPath(), parameters);
            }
        } catch (CertPathValidatorException e) {
            if (e.getReason() == CertPathValidatorException.BasicReason.REVOKED) {
                throw new UaException(e.getIndex() == 0 ? StatusCodes.Bad_CertificateRevoked
                        : StatusCodes.Bad_CertificateIssuerRevoked, e);
            }
            throw new UaException(StatusCodes.Bad_SecurityChecksFailed, e);
        } catch (GeneralSecurityException | IOException e) {
            throw new UaException(StatusCodes.Bad_SecurityChecksFailed, e);
        }
    }
}
