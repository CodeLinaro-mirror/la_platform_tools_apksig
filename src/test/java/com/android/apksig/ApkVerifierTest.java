/*
 * Copyright (C) 2017 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.apksig;

import static com.android.apksig.ApkSigTestUtils.assertResultContainsSigners;
import static com.android.apksig.ApkSigTestUtils.assertResultContainsV32Signers;
import static com.android.apksig.ApkSigTestUtils.assertVerified;
import static com.android.apksig.ApkSignerTest.assertV31SignerTargetsMinApiLevel;
import static com.android.apksig.Constants.VERSION_APK_SIGNATURE_SCHEME_V2;
import static com.android.apksig.Constants.VERSION_APK_SIGNATURE_SCHEME_V3;
import static com.android.apksig.Constants.VERSION_APK_SIGNATURE_SCHEME_V31;
import static com.android.apksig.internal.util.Resources.FIRST_RSA_2048_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.SECOND_RSA_2048_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.THIRD_RSA_2048_SIGNER_RESOURCE_NAME;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeNoException;
import static org.junit.Assume.assumeTrue;

import com.android.apksig.ApkVerifier.Issue;
import com.android.apksig.ApkVerifier.IssueWithParams;
import com.android.apksig.ApkVerifier.Result;
import com.android.apksig.ApkVerifier.Result.SourceStampInfo.SourceStampVerificationStatus;
import com.android.apksig.apk.ApkFormatException;
import com.android.apksig.apk.ApkUtils;
import com.android.apksig.internal.apk.ApkSigningBlockUtils;
import com.android.apksig.internal.apk.ContentDigestAlgorithm;
import com.android.apksig.internal.apk.SignatureAlgorithm;
import com.android.apksig.internal.apk.v2.V2SchemeConstants;
import com.android.apksig.internal.apk.v3.V3SchemeConstants;
import com.android.apksig.internal.apk.v4.V4ExtensionRegion;
import com.android.apksig.internal.apk.v4.V4SchemeSigner;
import com.android.apksig.internal.apk.v4.V4Signature;
import com.android.apksig.internal.util.AndroidSdkVersion;
import com.android.apksig.internal.util.HexEncoding;
import com.android.apksig.internal.util.Pair;
import com.android.apksig.internal.util.Resources;
import com.android.apksig.util.DataSource;
import com.android.apksig.util.DataSources;
import com.android.apksig.util.RunnablesExecutor;

import org.junit.Assume;
import org.junit.Ignore;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;
import java.util.stream.Stream;

@RunWith(JUnit4.class)
public class ApkVerifierTest {
    @Rule
    public TemporaryFolder mTemporaryFolder = new TemporaryFolder();

    private Provider mAddedMlDsaProvider;

    @org.junit.After
    public void tearDownMlDsaProvider() {
        if (mAddedMlDsaProvider != null) {
            Security.removeProvider(mAddedMlDsaProvider.getName());
            mAddedMlDsaProvider = null;
        }
    }

    private void enableMlDsaForTest() {
        if (mAddedMlDsaProvider == null) {
            mAddedMlDsaProvider = ApkSigTestUtils.installMlDsaProviderIfNeeded();
        }
        assumeTrue("ML-DSA not available", ApkSigTestUtils.isMlDsaSupported());
    }

    private static final String[] DSA_KEY_NAMES = {"1024", "2048", "3072"};
    private static final String[] DSA_KEY_NAMES_1024_AND_SMALLER = {"1024"};
    private static final String[] DSA_KEY_NAMES_2048_AND_LARGER = {"2048", "3072"};
    private static final String[] EC_KEY_NAMES = {"p256", "p384", "p521"};
    private static final String[] RSA_KEY_NAMES = {"1024", "2048", "3072", "4096", "8192", "16384"};
    private static final String[] RSA_KEY_NAMES_2048_AND_LARGER = {
            "2048", "3072", "4096", "8192", "16384"
    };

    private static final String RSA_2048_CERT_SHA256_DIGEST =
            "fb5dbd3c669af9fc236c6991e6387b7f11ff0590997f22d0f5c74ff40e04fca8";
    private static final String EC_P256_CERT_SHA256_DIGEST =
            "6a8b96e278e58f62cfe3584022cec1d0527fcb85a9e5d2e1694eb0405be5b599";
    private static final String RSA_2048_CHUNKED_SHA256_DIGEST =
            "0a457e6dd7cc8d4dde28a4dae843032de5fbe58123eedd0a31e7f958f23e1626";
    private static final String RSA_2048_CHUNKED_SHA256_DIGEST_FROM_INCORRECTLY_SIGNED_APK =
            "0a457e6dd7cc8d4dde28a4dae843032de5fbe58101eedd0a31e7f958f23e1626";

    @Test
    public void testOriginalAccepted() throws Exception {
        // APK signed with v1 and v2 schemes. Obtained by building
        // cts/hostsidetests/appsecurity/test-apps/tinyapp.
        // This APK is used as a basis for many of the other tests here. Hence, we check that this
        // APK verifies.
        assertVerified(verify("original.apk"));
    }

    @Test
    public void testV1OneSignerMD5withRSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        assertVerifiedForEach(
                "v1-only-with-rsa-pkcs1-md5-1.2.840.113549.1.1.1-%s.apk", RSA_KEY_NAMES);
        assertVerifiedForEach(
                "v1-only-with-rsa-pkcs1-md5-1.2.840.113549.1.1.4-%s.apk", RSA_KEY_NAMES);
    }

    @Test
    public void testV1OneSignerSHA1withRSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        assertVerifiedForEach(
                "v1-only-with-rsa-pkcs1-sha1-1.2.840.113549.1.1.1-%s.apk", RSA_KEY_NAMES);
        assertVerifiedForEach(
                "v1-only-with-rsa-pkcs1-sha1-1.2.840.113549.1.1.5-%s.apk", RSA_KEY_NAMES);
    }

    @Test
    public void testV1OneSignerSHA224withRSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        assertVerifiedForEach(
                "v1-only-with-rsa-pkcs1-sha224-1.2.840.113549.1.1.1-%s.apk", RSA_KEY_NAMES);
        assertVerifiedForEach(
                "v1-only-with-rsa-pkcs1-sha224-1.2.840.113549.1.1.14-%s.apk", RSA_KEY_NAMES);
    }

    @Test
    public void testV1OneSignerSHA256withRSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        assertVerifiedForEach(
                "v1-only-with-rsa-pkcs1-sha256-1.2.840.113549.1.1.1-%s.apk", RSA_KEY_NAMES);
        assertVerifiedForEach(
                "v1-only-with-rsa-pkcs1-sha256-1.2.840.113549.1.1.11-%s.apk", RSA_KEY_NAMES);
    }

    @Test
    public void testV1OneSignerSHA384withRSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        assertVerifiedForEach(
                "v1-only-with-rsa-pkcs1-sha384-1.2.840.113549.1.1.1-%s.apk", RSA_KEY_NAMES);
        assertVerifiedForEach(
                "v1-only-with-rsa-pkcs1-sha384-1.2.840.113549.1.1.12-%s.apk", RSA_KEY_NAMES);
    }

    @Test
    public void testV1OneSignerSHA512withRSAVerifies() throws Exception {
        // APK signed with v1 scheme only, one signer
        assertVerifiedForEach(
                "v1-only-with-rsa-pkcs1-sha512-1.2.840.113549.1.1.1-%s.apk", RSA_KEY_NAMES);
        assertVerifiedForEach(
                "v1-only-with-rsa-pkcs1-sha512-1.2.840.113549.1.1.13-%s.apk", RSA_KEY_NAMES);
    }

    @Test
    public void testV1OneSignerSHA1withECDSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        assertVerifiedForEach("v1-only-with-ecdsa-sha1-1.2.840.10045.2.1-%s.apk", EC_KEY_NAMES);
        assertVerifiedForEach("v1-only-with-ecdsa-sha1-1.2.840.10045.4.1-%s.apk", EC_KEY_NAMES);
    }

    @Test
    public void testV1OneSignerSHA224withECDSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        assertVerifiedForEach("v1-only-with-ecdsa-sha224-1.2.840.10045.2.1-%s.apk", EC_KEY_NAMES);
        assertVerifiedForEach("v1-only-with-ecdsa-sha224-1.2.840.10045.4.3.1-%s.apk", EC_KEY_NAMES);
    }

    @Test
    public void testV1OneSignerSHA256withECDSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        assertVerifiedForEach("v1-only-with-ecdsa-sha256-1.2.840.10045.2.1-%s.apk", EC_KEY_NAMES);
        assertVerifiedForEach("v1-only-with-ecdsa-sha256-1.2.840.10045.4.3.2-%s.apk", EC_KEY_NAMES);
    }

    @Test
    public void testV1OneSignerSHA384withECDSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        assertVerifiedForEach("v1-only-with-ecdsa-sha384-1.2.840.10045.2.1-%s.apk", EC_KEY_NAMES);
        assertVerifiedForEach("v1-only-with-ecdsa-sha384-1.2.840.10045.4.3.3-%s.apk", EC_KEY_NAMES);
    }

    @Test
    public void testV1OneSignerSHA512withECDSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        assertVerifiedForEach("v1-only-with-ecdsa-sha512-1.2.840.10045.2.1-%s.apk", EC_KEY_NAMES);
        assertVerifiedForEach("v1-only-with-ecdsa-sha512-1.2.840.10045.4.3.4-%s.apk", EC_KEY_NAMES);
    }

    @Test
    public void testV1OneSignerSHA1withDSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        // NOTE: This test is split into two because JCA Providers shipping with OpenJDK refuse to
        // verify DSA signatures with keys too long for the SHA-1 digest.
        assertVerifiedForEach(
                "v1-only-with-dsa-sha1-1.2.840.10040.4.1-%s.apk", DSA_KEY_NAMES_1024_AND_SMALLER);
        assertVerifiedForEach(
                "v1-only-with-dsa-sha1-1.2.840.10040.4.3-%s.apk", DSA_KEY_NAMES_1024_AND_SMALLER);
    }

    @Test
    public void testV1OneSignerSHA1withDSAAcceptedWithKeysTooLongForDigest() throws Exception {
        // APK signed with v1 scheme only, one signer

        // OpenJDK's default implementation of Signature.SHA1withDSA refuses to verify signatures
        // created with keys too long for the digest used. Android Package Manager does not reject
        // such signatures. We thus skip this test if Signature.SHA1withDSA exhibits this issue.
        PublicKey publicKey =
                Resources.toCertificate(getClass(), "dsa-2048.x509.pem").getPublicKey();
        Signature s = Signature.getInstance("SHA1withDSA");
        try {
            s.initVerify(publicKey);
        } catch (InvalidKeyException e) {
            assumeNoException(e);
        }

        assertVerifiedForEach(
                "v1-only-with-dsa-sha1-1.2.840.10040.4.1-%s.apk", DSA_KEY_NAMES_2048_AND_LARGER);
        assertVerifiedForEach(
                "v1-only-with-dsa-sha1-1.2.840.10040.4.3-%s.apk", DSA_KEY_NAMES_2048_AND_LARGER);
    }

    @Test
    public void testV1OneSignerSHA224withDSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        // NOTE: This test is split into two because JCA Providers shipping with OpenJDK refuse to
        // verify DSA signatures with keys too long for the SHA-224 digest.
        assertVerifiedForEach(
                "v1-only-with-dsa-sha224-1.2.840.10040.4.1-%s.apk", DSA_KEY_NAMES_1024_AND_SMALLER);
        assertVerifiedForEach(
                "v1-only-with-dsa-sha224-2.16.840.1.101.3.4.3.1-%s.apk",
                DSA_KEY_NAMES_1024_AND_SMALLER);
    }

    @Test
    public void testV1OneSignerSHA224withDSAAcceptedWithKeysTooLongForDigest() throws Exception {
        // APK signed with v1 scheme only, one signer

        // OpenJDK's default implementation of Signature.SHA224withDSA refuses to verify signatures
        // created with keys too long for the digest used. Android Package Manager does not reject
        // such signatures. We thus skip this test if Signature.SHA224withDSA exhibits this issue.
        PublicKey publicKey =
                Resources.toCertificate(getClass(), "dsa-2048.x509.pem").getPublicKey();
        Signature s = Signature.getInstance("SHA224withDSA");
        try {
            s.initVerify(publicKey);
        } catch (InvalidKeyException e) {
            assumeNoException(e);
        }
        assertVerifiedForEach(
                "v1-only-with-dsa-sha224-1.2.840.10040.4.1-%s.apk", DSA_KEY_NAMES_2048_AND_LARGER);
        assertVerifiedForEach(
                "v1-only-with-dsa-sha224-2.16.840.1.101.3.4.3.1-%s.apk",
                DSA_KEY_NAMES_2048_AND_LARGER);
    }

    @Test
    public void testV1OneSignerSHA256withDSAAccepted() throws Exception {
        // APK signed with v1 scheme only, one signer
        assertVerifiedForEach("v1-only-with-dsa-sha256-1.2.840.10040.4.1-%s.apk", DSA_KEY_NAMES);
        assertVerifiedForEach(
                "v1-only-with-dsa-sha256-2.16.840.1.101.3.4.3.2-%s.apk", DSA_KEY_NAMES);
    }

    @Test
    public void testV1MaxSupportedSignersAccepted() throws Exception {
        // The APK Signature Scheme V1 supports a maximum of 10 signers; this test ensures an
        // APK signed with that many signers successfully verifies.
        assertVerified(verify("v1-only-10-signers.apk"));
    }

    @Test
    public void testV1MoreThanMaxSupportedSignersRejected() throws Exception {
        // This test ensure an APK signed with more than the supported number of signers fails
        // to verify.
        assertVerificationFailure("v1-only-11-signers.apk", Issue.JAR_SIG_MAX_SIGNATURES_EXCEEDED);
    }

    @Test
    public void testV2StrippedRejected() throws Exception {
        // APK signed with v1 and v2 schemes, but v2 signature was stripped from the file (by using
        // zipalign).
        // This should fail because the v1 signature indicates that the APK was supposed to be
        // signed with v2 scheme as well, making the platform's anti-stripping protections reject
        // the APK.
        assertVerificationFailure("v2-stripped.apk", Issue.JAR_SIG_MISSING_APK_SIG_REFERENCED);

        // Similar to above, but the X-Android-APK-Signed anti-stripping header in v1 signature
        // lists unknown signature schemes in addition to APK Signature Scheme v2. Unknown schemes
        // should be ignored.
        assertVerificationFailure(
                "v2-stripped-with-ignorable-signing-schemes.apk",
                Issue.JAR_SIG_MISSING_APK_SIG_REFERENCED);
    }

    @Test
    public void testV3StrippedRejected() throws Exception {
        // APK signed with v2 and v3 schemes, but v3 signature was stripped from the file by
        // modifying the v3 block ID to be the verity padding block ID. Without the stripping
        // protection this modification ignores the v3 signing scheme block.
        assertVerificationFailure("v3-stripped.apk", Issue.V2_SIG_MISSING_APK_SIG_REFERENCED);
    }

    @Test
    public void testSignaturesIgnoredForMaxSDK() throws Exception {
        // The V2 signature scheme was introduced in N, and V3 was introduced in P. This test
        // verifies a max SDK of pre-P ignores the V3 signature and a max SDK of pre-N ignores both
        // the V2 and V3 signatures.
        assertVerified(
                verifyForMaxSdkVersion(
                        "v1v2v3-with-rsa-2048-lineage-3-signers.apk", AndroidSdkVersion.O));
        assertVerified(
                verifyForMaxSdkVersion(
                        "v1v2v3-with-rsa-2048-lineage-3-signers.apk", AndroidSdkVersion.M));
    }

    @Test
    public void testGetResultLineage() throws  Exception {
        DataSource apk = DataSources.asDataSource(ByteBuffer.wrap(Resources.toByteArray(getClass(),
                "v31-tgt-33-no-v3-attr.apk")));
        int sdkVersion = AndroidSdkVersion.O;
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(apk);

        Result result = ApkVerifier.getSigningBlockResult(
                apk, zipSections, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V31);

        assertTrue(ApkVerifier.getLineageFromResult(
                result, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V31).size() == 2);
        assertEquals(ApkVerifier.getLineageFromResult(
                                result, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V31)
                        .getCertificatesInLineage().get(1),
                result.getV31SchemeSigners().get(0).getCertificate());

        SigningCertificateLineageTest.assertLineageContainsExpectedSigners(
                ApkVerifier.getLineageFromResult(
                        result, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V31),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testGetResultV3Lineage() throws  Exception {
        DataSource apk = DataSources.asDataSource(ByteBuffer.wrap(Resources.toByteArray(getClass(),
                "v3-rsa-2048_2-tgt-dev-release.apk")));
        int sdkVersion = AndroidSdkVersion.N;
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(apk);

        Result result = ApkVerifier.getSigningBlockResult(
                apk, zipSections, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V3);

        assertTrue(ApkVerifier.getLineageFromResult(
                result, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V3).size() == 2);
        assertEquals(ApkVerifier.getLineageFromResult(
                                result, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V3)
                        .getCertificatesInLineage().get(1),
                result.getV3SchemeSigners().get(0).getCertificate());

        SigningCertificateLineageTest.assertLineageContainsExpectedSigners(
                ApkVerifier.getLineageFromResult(
                        result, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V3),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testGetResultNoLineageApk() throws  Exception {
        DataSource apk = DataSources.asDataSource(ByteBuffer.wrap(Resources.toByteArray(getClass(),
                "v31-empty-lineage-no-v3.apk")));
        int sdkVersion = AndroidSdkVersion.N;
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(apk);

        Result result = ApkVerifier.getSigningBlockResult(
                apk, zipSections, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V31);

        assertTrue(result != null);
        assertTrue(!ApkVerifier.containsLineageErrors(result));
        assertTrue(ApkVerifier.getLineageFromResult(
                result, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V31) != null);
        assertEquals(ApkVerifier.getLineageFromResult(
                                result, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V31)
                        .getCertificatesInLineage().get(0),
                result.getV31SchemeSigners().get(0).getCertificate());
    }

    @Test
    public void testGetResultNoV31Apk() throws  Exception {
        DataSource apk = DataSources.asDataSource(ByteBuffer.wrap(Resources.toByteArray(getClass(),
                "v3-rsa-2048_2-tgt-dev-release.apk")));
        int sdkVersion = AndroidSdkVersion.N;
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(apk);

        Result result = ApkVerifier.getSigningBlockResult(
                apk, zipSections, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V31);

        assertTrue(result.getV31SchemeSigners().isEmpty());
    }

    @Test
    public void testGetResultFromV3BlockFromV31SignedApk() throws  Exception {
        DataSource apk = DataSources.asDataSource(ByteBuffer.wrap(Resources.toByteArray(getClass(),
                "v31-rsa-2048_2-tgt-33-1-tgt-28.apk")));
        int sdkVersion = AndroidSdkVersion.N;
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(apk);

        Result result =
                ApkVerifier.getSigningBlockResult(
                        apk, zipSections, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V3);

        assertTrue(!result.getV3SchemeSigners().isEmpty());
        assertTrue(ApkVerifier.getLineageFromResult(
                        result, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V3)
                .getCertificatesInLineage()
                .equals(Arrays.asList(result.getV3SchemeSigners().get(0).getCertificate())));
    }

    @Test
    public void testGetResultContainsLineageErrors() throws  Exception {
        DataSource apk = DataSources.asDataSource(ByteBuffer.wrap(Resources.toByteArray(getClass(),
                "v31-2elem-incorrect-lineage.apk")));
        int sdkVersion = AndroidSdkVersion.P;
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(apk);

        Result result = ApkVerifier.getSigningBlockResult(
                apk, zipSections, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V31);

        assertTrue(result != null);
        assertTrue(ApkVerifier.containsLineageErrors(result));
        assertTrue(ApkVerifier.getLineageFromResult(
                result, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V31) == null);
    }

    @Test
    public void testGetResultDigests() throws  Exception {
        DataSource apk = DataSources.asDataSource(ByteBuffer.wrap(Resources.toByteArray(getClass(),
                "v31-empty-lineage-no-v3.apk")));
        int sdkVersion = AndroidSdkVersion.N;
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(apk);

        Result result = ApkVerifier.getSigningBlockResult(
                apk, zipSections, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V31);

        Map<ContentDigestAlgorithm, byte[]> digests =
                ApkVerifier.getContentDigestsFromResult(
                        result, VERSION_APK_SIGNATURE_SCHEME_V31);

        assertTrue(digests.size() == 1);
        assertTrue(digests.containsKey(ContentDigestAlgorithm.CHUNKED_SHA256));
        assertTrue(RSA_2048_CHUNKED_SHA256_DIGEST.equalsIgnoreCase(
                ApkSigningBlockUtils.toHex(digests.get(ContentDigestAlgorithm.CHUNKED_SHA256))));
    }

    @Test
    public void testGetV3ResultDigests() throws  Exception {
        DataSource apk = DataSources.asDataSource(ByteBuffer.wrap(Resources.toByteArray(getClass(),
                "v31-rsa-2048_2-tgt-33-1-tgt-28.apk")));
        int sdkVersion = AndroidSdkVersion.N;
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(apk);

        Result result = ApkVerifier.getSigningBlockResult(
                apk, zipSections, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V3);

        Map<ContentDigestAlgorithm, byte[]> digests =
                ApkVerifier.getContentDigestsFromResult(
                        result, VERSION_APK_SIGNATURE_SCHEME_V3);

        assertTrue(digests.size() == 1);
        assertTrue(digests.containsKey(ContentDigestAlgorithm.CHUNKED_SHA256));
        assertTrue(RSA_2048_CHUNKED_SHA256_DIGEST.equalsIgnoreCase(
                ApkSigningBlockUtils.toHex(digests.get(ContentDigestAlgorithm.CHUNKED_SHA256))));
    }

    @Test
    public void testGetV2ResultDigests() throws  Exception {
        DataSource apk = DataSources.asDataSource(ByteBuffer.wrap(Resources.toByteArray(getClass(),
                "v31-rsa-2048_2-tgt-33-1-tgt-28.apk")));
        int sdkVersion = AndroidSdkVersion.N;
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(apk);

        Result result =ApkVerifier.getSigningBlockResult(
                apk, zipSections, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V2);

        Map<ContentDigestAlgorithm, byte[]> digests =
                ApkVerifier.getContentDigestsFromResult(
                        result, VERSION_APK_SIGNATURE_SCHEME_V2);

        assertTrue(digests.size() == 1);
        assertTrue(digests.containsKey(ContentDigestAlgorithm.CHUNKED_SHA256));
        assertTrue(RSA_2048_CHUNKED_SHA256_DIGEST.equalsIgnoreCase(
                ApkSigningBlockUtils.toHex(digests.get(ContentDigestAlgorithm.CHUNKED_SHA256))));
    }

    @Test
    public void testGetResultIncorrectDigests() throws  Exception {
        DataSource apk = DataSources.asDataSource(ByteBuffer.wrap(Resources.toByteArray(getClass(),
                "v31-2elem-lineage-incorrect-digest.apk")));
        int sdkVersion = AndroidSdkVersion.S;
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(apk);

        Result result = ApkVerifier.getSigningBlockResult(
                apk, zipSections, sdkVersion, VERSION_APK_SIGNATURE_SCHEME_V31);

        Map<ContentDigestAlgorithm, byte[]> digests =
                ApkVerifier.getContentDigestsFromResult(
                        result, VERSION_APK_SIGNATURE_SCHEME_V31);

        assertTrue(digests.size() == 1);
        assertTrue(digests.containsKey(ContentDigestAlgorithm.CHUNKED_SHA256));
        assertTrue(!RSA_2048_CHUNKED_SHA256_DIGEST.equalsIgnoreCase(
                ApkSigningBlockUtils.toHex(digests.get(ContentDigestAlgorithm.CHUNKED_SHA256))));
        assertTrue(RSA_2048_CHUNKED_SHA256_DIGEST_FROM_INCORRECTLY_SIGNED_APK.equalsIgnoreCase(
                ApkSigningBlockUtils.toHex(digests.get(ContentDigestAlgorithm.CHUNKED_SHA256))));
    }

    @Test
    public void testV2OneSignerOneSignatureAccepted() throws Exception {
        // APK signed with v2 scheme only, one signer, one signature
        assertVerifiedForEachForMinSdkVersion(
                "v2-only-with-dsa-sha256-%s.apk", DSA_KEY_NAMES, AndroidSdkVersion.N);
        assertVerifiedForEachForMinSdkVersion(
                "v2-only-with-ecdsa-sha256-%s.apk", EC_KEY_NAMES, AndroidSdkVersion.N);
        assertVerifiedForEachForMinSdkVersion(
                "v2-only-with-rsa-pkcs1-sha256-%s.apk", RSA_KEY_NAMES, AndroidSdkVersion.N);
        // RSA-PSS signatures tested in a separate test below

        // DSA with SHA-512 is not supported by Android platform and thus APK Signature Scheme v2
        // does not support that either
        // assertInstallSucceedsForEach("v2-only-with-dsa-sha512-%s.apk", DSA_KEY_NAMES);
        assertVerifiedForEachForMinSdkVersion(
                "v2-only-with-ecdsa-sha512-%s.apk", EC_KEY_NAMES, AndroidSdkVersion.N);
        assertVerifiedForEachForMinSdkVersion(
                "v2-only-with-rsa-pkcs1-sha512-%s.apk", RSA_KEY_NAMES, AndroidSdkVersion.N);
    }

    @Test
    public void testV3OneSignerOneSignatureAccepted() throws Exception {
        // APK signed with v3 scheme only, one signer, one signature
        assertVerifiedForEachForMinSdkVersion(
                "v3-only-with-dsa-sha256-%s.apk", DSA_KEY_NAMES, AndroidSdkVersion.P);
        assertVerifiedForEachForMinSdkVersion(
                "v3-only-with-ecdsa-sha256-%s.apk", EC_KEY_NAMES, AndroidSdkVersion.P);
        assertVerifiedForEachForMinSdkVersion(
                "v3-only-with-rsa-pkcs1-sha256-%s.apk", RSA_KEY_NAMES, AndroidSdkVersion.P);

        assertVerifiedForEachForMinSdkVersion(
                "v3-only-with-ecdsa-sha512-%s.apk", EC_KEY_NAMES, AndroidSdkVersion.P);
        assertVerifiedForEachForMinSdkVersion(
                "v3-only-with-rsa-pkcs1-sha512-%s.apk", RSA_KEY_NAMES, AndroidSdkVersion.P);
    }

    @Test
    public void testV2OneSignerOneRsaPssSignatureAccepted() throws Exception {
        assumeThatRsaPssAvailable();
        // APK signed with v2 scheme only, one signer, one signature
        assertVerifiedForEachForMinSdkVersion(
                "v2-only-with-rsa-pss-sha256-%s.apk", RSA_KEY_NAMES, AndroidSdkVersion.N);
        assertVerifiedForEachForMinSdkVersion(
                "v2-only-with-rsa-pss-sha512-%s.apk",
                RSA_KEY_NAMES_2048_AND_LARGER, // 1024-bit key is too short for PSS with SHA-512
                AndroidSdkVersion.N);
    }

    @Test
    public void testV2SignatureDoesNotMatchSignedDataRejected() throws Exception {
        // APK signed with v2 scheme only, but the signature over signed-data does not verify

        // Bitflip in certificate field inside signed-data. Based on
        // v2-only-with-dsa-sha256-1024.apk.
        assertVerificationFailure(
                "v2-only-with-dsa-sha256-1024-sig-does-not-verify.apk",
                Issue.V2_SIG_DID_NOT_VERIFY);

        // Signature claims to be RSA PKCS#1 v1.5 with SHA-256, but is actually using SHA-512.
        // Based on v2-only-with-rsa-pkcs1-sha256-2048.apk.
        assertVerificationIssue(
                verify("v2-only-with-rsa-pkcs1-sha256-2048-sig-does-not-verify.apk"),
                true,
                Issue.V2_SIG_VERIFY_EXCEPTION, Issue.V2_SIG_DID_NOT_VERIFY);

        // Bitflip in the ECDSA signature. Based on v2-only-with-ecdsa-sha256-p256.apk.
        assertVerificationFailure(
                "v2-only-with-ecdsa-sha256-p256-sig-does-not-verify.apk",
                Issue.V2_SIG_DID_NOT_VERIFY);
    }

    @Test
    public void testV3SignatureDoesNotMatchSignedDataRejected() throws Exception {
        // APK signed with v3 scheme only, but the signature over signed-data does not verify

        // Bitflip in DSA signature. Based on v3-only-with-dsa-sha256-2048.apk.
        assertVerificationFailure(
                "v3-only-with-dsa-sha256-2048-sig-does-not-verify.apk",
                Issue.V3_SIG_DID_NOT_VERIFY);

        // Bitflip in signed data. Based on v3-only-with-rsa-pkcs1-sha256-3072.apk
        assertVerificationFailure(
                "v3-only-with-rsa-pkcs1-sha256-3072-sig-does-not-verify.apk",
                Issue.V3_SIG_DID_NOT_VERIFY);

        // Based on v3-only-with-ecdsa-sha512-p521 with the signature ID changed to be ECDSA with
        // SHA-256.
        assertVerificationFailure(
                "v3-only-with-ecdsa-sha512-p521-sig-does-not-verify.apk",
                Issue.V3_SIG_DID_NOT_VERIFY);
    }

    @Test
    public void testV2RsaPssSignatureDoesNotMatchSignedDataRejected() throws Exception {
        assumeThatRsaPssAvailable();

        // APK signed with v2 scheme only, but the signature over signed-data does not verify.

        // Signature claims to be RSA PSS with SHA-256 and 32 bytes of salt, but is actually using 0
        // bytes of salt. Based on v2-only-with-rsa-pkcs1-sha256-2048.apk. Obtained by modifying APK
        // signer to use the wrong amount of salt.
        assertVerificationFailure(
                "v2-only-with-rsa-pss-sha256-2048-sig-does-not-verify.apk",
                Issue.V2_SIG_DID_NOT_VERIFY);
    }

    @Test
    public void testV2ContentDigestMismatchRejected() throws Exception {
        // APK signed with v2 scheme only, but the digest of contents does not match the digest
        // stored in signed-data
        ApkVerifier.Issue error = Issue.V2_SIG_APK_DIGEST_DID_NOT_VERIFY;

        // Based on v2-only-with-rsa-pkcs1-sha512-4096.apk. Obtained by modifying APK signer to
        // flip the leftmost bit in content digest before signing signed-data.
        assertVerificationFailure("v2-only-with-rsa-pkcs1-sha512-4096-digest-mismatch.apk", error);

        // Based on v2-only-with-ecdsa-sha256-p256.apk. Obtained by modifying APK signer to flip the
        // leftmost bit in content digest before signing signed-data.
        assertVerificationFailure("v2-only-with-ecdsa-sha256-p256-digest-mismatch.apk", error);
    }

    @Test
    public void testV3ContentDigestMismatchRejected() throws Exception {
        // APK signed with v3 scheme only, but the digest of contents does not match the digest
        // stored in signed-data.

        // Based on v3-only-with-rsa-pkcs1-sha512-8192. Obtained by flipping a bit in the local
        // file header of the APK.
        assertVerificationFailure(
                "v3-only-with-rsa-pkcs1-sha512-8192-digest-mismatch.apk",
                Issue.V3_SIG_APK_DIGEST_DID_NOT_VERIFY);

        // Based on v3-only-with-dsa-sha256-3072.apk. Obtained by modifying APK signer to flip the
        // leftmost bit in content digest before signing signed-data.
        assertVerificationFailure(
                "v3-only-with-dsa-sha256-3072-digest-mismatch.apk",
                Issue.V3_SIG_APK_DIGEST_DID_NOT_VERIFY);
    }

    @Test
    public void testNoApkSignatureSchemeBlockRejected() throws Exception {
        // APK signed with v2 scheme only, but the rules for verifying APK Signature Scheme v2
        // signatures say that this APK must not be verified using APK Signature Scheme v2.

        // Obtained from v2-only-with-rsa-pkcs1-sha512-4096.apk by flipping a bit in the magic
        // field in the footer of APK Signing Block. This makes the APK Signing Block disappear.
        assertVerificationFailure(
                "v2-only-wrong-apk-sig-block-magic.apk", Issue.JAR_SIG_NO_MANIFEST);

        // Obtained by modifying APK signer to insert "GARBAGE" between ZIP Central Directory and
        // End of Central Directory. The APK is otherwise fine and is signed with APK Signature
        // Scheme v2. Based on v2-only-with-rsa-pkcs1-sha256.apk.
        assertVerificationFailure(
                "v2-only-garbage-between-cd-and-eocd.apk", Issue.JAR_SIG_NO_MANIFEST);

        // Obtained by modifying the size in APK Signature Block header. Based on
        // v2-only-with-ecdsa-sha512-p521.apk.
        assertVerificationFailure(
                "v2-only-apk-sig-block-size-mismatch.apk", Issue.JAR_SIG_NO_MANIFEST);

        // Obtained by modifying the ID under which APK Signature Scheme v2 Block is stored in
        // APK Signing Block and by modifying the APK signer to not insert anti-stripping
        // protections into JAR Signature. The APK should appear as having no APK Signature Scheme
        // v2 Block and should thus successfully verify using JAR Signature Scheme.
        assertVerified(verify("v1-with-apk-sig-block-but-without-apk-sig-scheme-v2-block.apk"));
    }

    @Test
    public void testNoV3ApkSignatureSchemeBlockRejected() throws Exception {
        // Obtained from v3-only-with-ecdsa-sha512-p384.apk by flipping a bit in the magic field
        // in the footer of the APK Signing Block.
        assertVerificationFailure(
                "v3-only-with-ecdsa-sha512-p384-wrong-apk-sig-block-magic.apk",
                Issue.JAR_SIG_NO_MANIFEST);

        // Obtained from v3-only-with-rsa-pkcs1-sha512-4096.apk by modifying the size in the APK
        // Signature Block header and footer.
        assertVerificationFailure(
                "v3-only-with-rsa-pkcs1-sha512-4096-apk-sig-block-size-mismatch.apk",
                Issue.JAR_SIG_NO_MANIFEST);
    }

    @Test(expected = ApkFormatException.class)
    public void testTruncatedZipCentralDirectoryRejected() throws Exception {
        // Obtained by modifying APK signer to truncate the ZIP Central Directory by one byte. The
        // APK is otherwise fine and is signed with APK Signature Scheme v2. Based on
        // v2-only-with-rsa-pkcs1-sha256.apk
        verify("v2-only-truncated-cd.apk");
    }

    @Test
    public void testV2UnknownPairIgnoredInApkSigningBlock() throws Exception {
        // Obtained by modifying APK signer to emit an unknown ID-value pair into APK Signing Block
        // before the ID-value pair containing the APK Signature Scheme v2 Block. The unknown
        // ID-value should be ignored.
        assertVerified(
                verifyForMinSdkVersion(
                        "v2-only-unknown-pair-in-apk-sig-block.apk", AndroidSdkVersion.N));
    }

    @Test
    public void testV3UnknownPairIgnoredInApkSigningBlock() throws Exception {
        // Obtained by modifying APK signer to emit an unknown ID value pair into APK Signing Block
        // before the ID value pair containing the APK Signature Scheme v3 Block. The unknown
        // ID value should be ignored.
        assertVerified(
                verifyForMinSdkVersion(
                        "v3-only-unknown-pair-in-apk-sig-block.apk", AndroidSdkVersion.P));
    }

    @Test
    public void testV2UnknownSignatureAlgorithmsIgnored() throws Exception {
        // APK is signed with a known signature algorithm and with a couple of unknown ones.
        // Obtained by modifying APK signer to use "unknown" signature algorithms in addition to
        // known ones.
        assertVerified(
                verifyForMinSdkVersion(
                        "v2-only-with-ignorable-unsupported-sig-algs.apk", AndroidSdkVersion.N));
    }

    @Test
    public void testV3UnknownSignatureAlgorithmsIgnored() throws Exception {
        // APK is signed with a known signature algorithm and a couple of unknown ones.
        // Obtained by modifying APK signer to use "unknown" signature algorithms in addition to
        // known ones.
        assertVerified(
                verifyForMinSdkVersion(
                        "v3-only-with-ignorable-unsupported-sig-algs.apk", AndroidSdkVersion.P));
    }

    @Test
    public void testV3WithOnlyUnknownSignatureAlgorithmsRejected() throws Exception {
        // APK is only signed with an unknown signature algorithm. Obtained by modifying APK
        // signer's ID for a known signature algorithm.
        assertVerificationFailure(
                "v3-only-no-supported-sig-algs.apk", Issue.V3_SIG_NO_SUPPORTED_SIGNATURES);
    }

    @Test
    public void testV2UnknownAdditionalAttributeIgnored() throws Exception {
        // APK's v2 signature contains an unknown additional attribute, but is otherwise fine.
        // Obtained by modifying APK signer to output an additional attribute with ID 0x01020304
        // and value 0x05060708.
        assertVerified(
                verifyForMinSdkVersion("v2-only-unknown-additional-attr.apk", AndroidSdkVersion.N));
    }

    @Test
    public void testV3UnknownAdditionalAttributeIgnored() throws Exception {
        // APK's v3 signature contains unknown additional attributes before and after the lineage.
        // Obtained by modifying APK signer to output additional attributes with IDs 0x11223344
        // and 0x99aabbcc with values 0x55667788 and 0xddeeff00
        assertVerified(
                verifyForMinSdkVersion("v3-only-unknown-additional-attr.apk", AndroidSdkVersion.P));

        // APK's v2 and v3 signatures contain unknown additional attributes before and after the
        // anti-stripping and lineage attributes.
        assertVerified(
                verifyForMinSdkVersion("v2v3-unknown-additional-attr.apk", AndroidSdkVersion.P));
    }

    @Test
    public void testV2MismatchBetweenSignaturesAndDigestsBlockRejected() throws Exception {
        // APK is signed with a single signature algorithm, but the digests block claims that it is
        // signed with two different signature algorithms. Obtained by modifying APK Signer to
        // emit an additional digest record with signature algorithm 0x12345678.
        assertVerificationFailure(
                "v2-only-signatures-and-digests-block-mismatch.apk",
                Issue.V2_SIG_SIG_ALG_MISMATCH_BETWEEN_SIGNATURES_AND_DIGESTS_RECORDS);
    }

    @Test
    public void testV3MismatchBetweenSignaturesAndDigestsBlockRejected() throws Exception {
        // APK is signed with a single signature algorithm, but the digests block claims that it is
        // signed with two different signature algorithms. Obtained by modifying APK Signer to
        // emit an additional digest record with signature algorithm 0x11223344.
        assertVerificationFailure(
                "v3-only-signatures-and-digests-block-mismatch.apk",
                Issue.V3_SIG_SIG_ALG_MISMATCH_BETWEEN_SIGNATURES_AND_DIGESTS_RECORDS);
    }

    @Test
    public void testV2MismatchBetweenPublicKeyAndCertificateRejected() throws Exception {
        // APK is signed with v2 only. The public key field does not match the public key in the
        // leaf certificate. Obtained by modifying APK signer to write out a modified leaf
        // certificate where the RSA modulus has a bitflip.
        assertVerificationFailure(
                "v2-only-cert-and-public-key-mismatch.apk",
                Issue.V2_SIG_PUBLIC_KEY_MISMATCH_BETWEEN_CERTIFICATE_AND_SIGNATURES_RECORD);
    }

    @Test
    public void testV3MismatchBetweenPublicKeyAndCertificateRejected() throws Exception {
        // APK is signed with v3 only. The public key field does not match the public key in the
        // leaf certificate. Obtained by modifying APK signer to write out a modified leaf
        // certificate where the RSA modulus has a bitflip.
        assertVerificationFailure(
                "v3-only-cert-and-public-key-mismatch.apk",
                Issue.V3_SIG_PUBLIC_KEY_MISMATCH_BETWEEN_CERTIFICATE_AND_SIGNATURES_RECORD);
    }

    @Test
    public void testV2SignerBlockWithNoCertificatesRejected() throws Exception {
        // APK is signed with v2 only. There are no certificates listed in the signer block.
        // Obtained by modifying APK signer to output no certificates.
        assertVerificationFailure("v2-only-no-certs-in-sig.apk", Issue.V2_SIG_NO_CERTIFICATES);
    }

    @Test
    public void testV3SignerBlockWithNoCertificatesRejected() throws Exception {
        // APK is signed with v3 only. There are no certificates listed in the signer block.
        // Obtained by modifying APK signer to output no certificates.
        assertVerificationFailure("v3-only-no-certs-in-sig.apk", Issue.V3_SIG_NO_CERTIFICATES);
    }

    @Test
    public void testTwoSignersAccepted() throws Exception {
        // APK signed by two different signers
        assertVerified(verify("two-signers.apk"));
        assertVerified(verify("v1-only-two-signers.apk"));
        assertVerified(verifyForMinSdkVersion("v2-only-two-signers.apk", AndroidSdkVersion.N));
    }

    @Test
    public void testV2TwoSignersRejectedWhenOneBroken() throws Exception {
        // Bitflip in the ECDSA signature of second signer. Based on two-signers.apk.
        // This asserts that breakage in any signer leads to rejection of the APK.
        assertVerificationFailure(
                "two-signers-second-signer-v2-broken.apk", Issue.V2_SIG_DID_NOT_VERIFY);
    }

    @Test
    public void testV2TwoSignersRejectedWhenOneWithoutSignatures() throws Exception {
        // APK v2-signed by two different signers. However, there are no signatures for the second
        // signer.
        assertVerificationFailure(
                "v2-only-two-signers-second-signer-no-sig.apk", Issue.V2_SIG_NO_SIGNATURES);
    }

    @Test
    public void testV2TwoSignersRejectedWhenOneWithoutSupportedSignatures() throws Exception {
        // APK v2-signed by two different signers. However, there are no supported signatures for
        // the second signer.
        assertVerificationFailure(
                "v2-only-two-signers-second-signer-no-supported-sig.apk",
                Issue.V2_SIG_NO_SUPPORTED_SIGNATURES);
    }

    @Test
    public void testV2MaxSupportedSignersAccepted() throws Exception {
        // The APK Signature Scheme v2 supports a maximum of 10 signers; this test ensures an
        // APK signed with that many signers successfully verifies.
        assertVerified(verifyForMinSdkVersion("v2-only-10-signers.apk", AndroidSdkVersion.N));
    }

    @Test
    public void testV2MoreThanMaxSupportedSignersRejected() throws Exception {
        // This test ensure an APK signed with more than the supported number of signers fails
        // to verify.
        assertVerificationFailure(
                verifyForMinSdkVersion("v2-only-11-signers.apk", AndroidSdkVersion.N),
                Issue.V2_SIG_MAX_SIGNATURES_EXCEEDED);
    }


    @Test
    public void testCorrectCertUsedFromPkcs7SignedDataCertsSet() throws Exception {
        // Obtained by prepending the rsa-1024 certificate to the PKCS#7 SignedData certificates set
        // of v1-only-with-rsa-pkcs1-sha1-1.2.840.113549.1.1.1-2048.apk META-INF/CERT.RSA. The certs
        // (in the order of appearance in the file) are thus: rsa-1024, rsa-2048. The package's
        // signing cert is rsa-2048.
        ApkVerifier.Result result = verify("v1-only-pkcs7-cert-bag-first-cert-not-used.apk");
        assertVerified(result);
        List<X509Certificate> signingCerts = result.getSignerCertificates();
        assertEquals(1, signingCerts.size());
        assertEquals(
                "fb5dbd3c669af9fc236c6991e6387b7f11ff0590997f22d0f5c74ff40e04fca8",
                HexEncoding.encode(sha256(signingCerts.get(0).getEncoded())));
    }

    @Test
    public void testV1SchemeSignatureCertNotReencoded() throws Exception {
        // Regression test for b/30148997 and b/18228011. When PackageManager does not preserve the
        // original encoded form of signing certificates, bad things happen, such as rejection of
        // completely valid updates to apps. The issue in b/30148997 and b/18228011 was that
        // PackageManager started re-encoding signing certs into DER. This normally produces exactly
        // the original form because X.509 certificates are supposed to be DER-encoded. However, a
        // small fraction of Android apps uses X.509 certificates which are not DER-encoded. For
        // such apps, re-encoding into DER changes the serialized form of the certificate, creating
        // a mismatch with the serialized form stored in the PackageManager database, leading to the
        // rejection of updates for the app.
        //
        // v1-only-with-rsa-1024-cert-not-der.apk cert's signature is not DER-encoded. It is
        // BER-encoded, with length encoded as two bytes instead of just one.
        // v1-only-with-rsa-1024-cert-not-der.apk META-INF/CERT.RSA was obtained from
        // v1-only-with-rsa-1024.apk META-INF/CERT.RSA by manually modifying the ASN.1 structure.
        ApkVerifier.Result result = verify("v1-only-with-rsa-1024-cert-not-der.apk");

        // On JDK 8u131 and newer, when the default (SUN) X.509 CertificateFactory implementation is
        // used, PKCS #7 signature verification fails because the certificate is not DER-encoded.
        // This contrived block of code disables this test in this scenario.
        if (!result.isVerified()) {
            List<ApkVerifier.Result.V1SchemeSignerInfo> signers = result.getV1SchemeSigners();
            if (signers.size() > 0) {
                ApkVerifier.Result.V1SchemeSignerInfo signer = signers.get(0);
                for (IssueWithParams issue : signer.getErrors()) {
                    if (issue.getIssue() == Issue.JAR_SIG_PARSE_EXCEPTION) {
                        CertificateFactory certFactory = CertificateFactory.getInstance("X.509");
                        if ("SUN".equals(certFactory.getProvider().getName())) {
                            Throwable exception = (Throwable) issue.getParams()[1];
                            Throwable e = exception;
                            while (e != null) {
                                String msg = e.getMessage();
                                e = e.getCause();
                                if ((msg != null)
                                        && (msg.contains("Redundant length bytes found"))) {
                                    Assume.assumeNoException(exception);
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }

        assertVerified(result);
        List<X509Certificate> signingCerts = result.getSignerCertificates();
        assertEquals(1, signingCerts.size());
        assertEquals(
                "c5d4535a7e1c8111687a8374b2198da6f5ff8d811a7a25aa99ef060669342fa9",
                HexEncoding.encode(sha256(signingCerts.get(0).getEncoded())));
    }

    @Test
    public void testV1SchemeSignatureCertNotReencoded2() throws Exception {
        // Regression test for b/30148997 and b/18228011. When PackageManager does not preserve the
        // original encoded form of signing certificates, bad things happen, such as rejection of
        // completely valid updates to apps. The issue in b/30148997 and b/18228011 was that
        // PackageManager started re-encoding signing certs into DER. This normally produces exactly
        // the original form because X.509 certificates are supposed to be DER-encoded. However, a
        // small fraction of Android apps uses X.509 certificates which are not DER-encoded. For
        // such apps, re-encoding into DER changes the serialized form of the certificate, creating
        // a mismatch with the serialized form stored in the PackageManager database, leading to the
        // rejection of updates for the app.
        //
        // v1-only-with-rsa-1024-cert-not-der2.apk cert's signature is not DER-encoded. It is
        // BER-encoded, with the BIT STRING value containing an extraneous leading 0x00 byte.
        // v1-only-with-rsa-1024-cert-not-der2.apk META-INF/CERT.RSA was obtained from
        // v1-only-with-rsa-1024.apk META-INF/CERT.RSA by manually modifying the ASN.1 structure.
        ApkVerifier.Result result = verify("v1-only-with-rsa-1024-cert-not-der2.apk");
        assertVerified(result);
        List<X509Certificate> signingCerts = result.getSignerCertificates();
        assertEquals(1, signingCerts.size());
        assertEquals(
                "da3da398de674541313deed77218ce94798531ea5131bb9b1bb4063ba4548cfb",
                HexEncoding.encode(sha256(signingCerts.get(0).getEncoded())));
    }

    @Test
    public void testMaxSizedZipEocdCommentAccepted() throws Exception {
        // Obtained by modifying apksigner to produce a max-sized (0xffff bytes long) ZIP End of
        // Central Directory comment, and signing the original.apk using the modified apksigner.
        assertVerified(verify("v1-only-max-sized-eocd-comment.apk"));
        assertVerified(
                verifyForMinSdkVersion("v2-only-max-sized-eocd-comment.apk", AndroidSdkVersion.N));
    }

    @Test
    public void testEmptyApk() throws Exception {
        // Unsigned empty ZIP archive
        try {
            verifyForMinSdkVersion("empty-unsigned.apk", 1);
            fail("ApkFormatException should've been thrown");
        } catch (ApkFormatException expected) {
        }

        // JAR-signed empty ZIP archive
        try {
            verifyForMinSdkVersion("v1-only-empty.apk", 18);
            fail("ApkFormatException should've been thrown");
        } catch (ApkFormatException expected) {
        }

        // APK Signature Scheme v2 signed empty ZIP archive
        try {
            verifyForMinSdkVersion("v2-only-empty.apk", AndroidSdkVersion.N);
            fail("ApkFormatException should've been thrown");
        } catch (ApkFormatException expected) {
        }

        // APK Signature Scheme v3 signed empty ZIP archive
        try {
            verifyForMinSdkVersion("v3-only-empty.apk", AndroidSdkVersion.P);
            fail("ApkFormatException should've been thrown");
        } catch (ApkFormatException expected) {
        }
    }

    @Test
    public void testTargetSandboxVersion2AndHigher() throws Exception {
        // This APK (and its variants below) use minSdkVersion 18, meaning it needs to be signed
        // with v1 and v2 schemes

        // This APK is signed with v1 and v2 schemes and thus should verify
        assertVerified(verify("targetSandboxVersion-2.apk"));

        // v1 signature is needed only if minSdkVersion is lower than 24
        assertVerificationFailure(
                verify("v2-only-targetSandboxVersion-2.apk"), Issue.JAR_SIG_NO_MANIFEST);
        assertVerified(verifyForMinSdkVersion("v2-only-targetSandboxVersion-2.apk", 24));

        // v2 signature is required
        assertVerificationFailure(
                verify("v1-only-targetSandboxVersion-2.apk"),
                Issue.NO_SIG_FOR_TARGET_SANDBOX_VERSION);
        assertVerificationFailure(
                verify("unsigned-targetSandboxVersion-2.apk"),
                Issue.NO_SIG_FOR_TARGET_SANDBOX_VERSION);

        // minSdkVersion 28, meaning v1 signature not needed
        assertVerified(verify("v2-only-targetSandboxVersion-3.apk"));
    }

    @Test
    public void testTargetSdkMinSchemeVersionNotMet() throws Exception {
        // Android 11 / SDK version 30 requires apps targeting this SDK version or higher must be
        // signed with at least the V2 signature scheme. This test verifies if an app is targeting
        // this SDK version and is only signed with a V1 signature then the verifier reports the
        // platform will not accept it.
        assertVerificationFailure(verify("v1-ec-p256-targetSdk-30.apk"),
                Issue.MIN_SIG_SCHEME_FOR_TARGET_SDK_NOT_MET);
    }

    @Test
    public void testTargetSdkMinSchemeVersionMet() throws Exception {
        // This test verifies if an app is signed with the minimum required signature scheme version
        // for the target SDK version then the verifier reports the platform will accept it.
        assertVerified(verify("v2-ec-p256-targetSdk-30.apk"));

        // If an app is only signed with a signature scheme higher than the required version for the
        // target SDK the verifier should also report that the platform will accept it.
        assertVerified(verify("v3-ec-p256-targetSdk-30.apk"));
    }

    @Test
    public void testTargetSdkMinSchemeVersionNotMetMaxLessThanTarget() throws Exception {
        // If the minimum signature scheme for the target SDK version is not met but the maximum
        // SDK version is less than the target then the verifier should report that the platform
        // will accept it since the specified max SDK version does not know about the minimum
        // signature scheme requirement.
        verifyForMaxSdkVersion("v1-ec-p256-targetSdk-30.apk", 29);
    }

    @Test
    public void testTargetSdkNoUsesSdkElement() throws Exception {
        // The target SDK minimum signature scheme version check will attempt to obtain the
        // targetSdkVersion attribute value from the uses-sdk element in the AndroidManifest. If
        // the targetSdkVersion is not specified then the verifier should behave the same as the
        // platform; the minSdkVersion should be used when available and when neither the minimum or
        // target SDK are specified a default value of 1 should be used. This test verifies that the
        // verifier does not fail when the uses-sdk element is not specified.
        verify("v1-only-no-uses-sdk.apk");
    }

    @Test
    public void testV1MultipleDigestAlgsInManifestAndSignatureFile() throws Exception {
        // MANIFEST.MF contains SHA-1 and SHA-256 digests for each entry, .SF contains only SHA-1
        // digests. This file was obtained by:
        //   jarsigner -sigalg SHA256withRSA -digestalg SHA-256 ... <file> ...
        //   jarsigner -sigalg SHA1withRSA -digestalg SHA1 ... <same file> ...
        assertVerified(verify("v1-sha1-sha256-manifest-and-sha1-sf.apk"));

        // MANIFEST.MF and .SF contain SHA-1 and SHA-256 digests for each entry. This file was
        // obtained by modifying apksigner to output multiple digests.
        assertVerified(verify("v1-sha1-sha256-manifest-and-sf.apk"));

        // One of the digests is wrong in either MANIFEST.MF or .SF. These files were obtained by
        // modifying apksigner to output multiple digests and to flip a bit to create a wrong
        // digest.

        // SHA-1 digests in MANIFEST.MF are wrong, but SHA-256 digests are OK.
        // The APK will fail to verify on API Level 17 and lower, but will verify on API Level 18
        // and higher.
        assertVerificationFailure(
                verify("v1-sha1-sha256-manifest-and-sf-with-sha1-wrong-in-manifest.apk"),
                Issue.JAR_SIG_ZIP_ENTRY_DIGEST_DID_NOT_VERIFY);
        assertVerificationFailure(
                verifyForMaxSdkVersion(
                        "v1-sha1-sha256-manifest-and-sf-with-sha1-wrong-in-manifest.apk", 17),
                Issue.JAR_SIG_ZIP_ENTRY_DIGEST_DID_NOT_VERIFY);
        assertVerified(
                verifyForMinSdkVersion(
                        "v1-sha1-sha256-manifest-and-sf-with-sha1-wrong-in-manifest.apk", 18));

        // SHA-1 digests in .SF are wrong, but SHA-256 digests are OK.
        // The APK will fail to verify on API Level 17 and lower, but will verify on API Level 18
        // and higher.
        assertVerificationFailure(
                verify("v1-sha1-sha256-manifest-and-sf-with-sha1-wrong-in-sf.apk"),
                Issue.JAR_SIG_MANIFEST_SECTION_DIGEST_DID_NOT_VERIFY);
        assertVerificationFailure(
                verifyForMaxSdkVersion(
                        "v1-sha1-sha256-manifest-and-sf-with-sha1-wrong-in-sf.apk", 17),
                Issue.JAR_SIG_MANIFEST_SECTION_DIGEST_DID_NOT_VERIFY);
        assertVerified(
                verifyForMinSdkVersion(
                        "v1-sha1-sha256-manifest-and-sf-with-sha1-wrong-in-sf.apk", 18));

        // SHA-256 digests in MANIFEST.MF are wrong, but SHA-1 digests are OK.
        // The APK will fail to verify on API Level 18 and higher, but will verify on API Level 17
        // and lower.
        assertVerificationFailure(
                verify("v1-sha1-sha256-manifest-and-sf-with-sha256-wrong-in-manifest.apk"),
                Issue.JAR_SIG_ZIP_ENTRY_DIGEST_DID_NOT_VERIFY);
        assertVerificationFailure(
                verifyForMinSdkVersion(
                        "v1-sha1-sha256-manifest-and-sf-with-sha256-wrong-in-manifest.apk", 18),
                Issue.JAR_SIG_ZIP_ENTRY_DIGEST_DID_NOT_VERIFY);
        assertVerified(
                verifyForMaxSdkVersion(
                        "v1-sha1-sha256-manifest-and-sf-with-sha256-wrong-in-manifest.apk", 17));

        // SHA-256 digests in .SF are wrong, but SHA-1 digests are OK.
        // The APK will fail to verify on API Level 18 and higher, but will verify on API Level 17
        // and lower.
        assertVerificationFailure(
                verify("v1-sha1-sha256-manifest-and-sf-with-sha256-wrong-in-sf.apk"),
                Issue.JAR_SIG_MANIFEST_SECTION_DIGEST_DID_NOT_VERIFY);
        assertVerificationFailure(
                verifyForMinSdkVersion(
                        "v1-sha1-sha256-manifest-and-sf-with-sha256-wrong-in-sf.apk", 18),
                Issue.JAR_SIG_MANIFEST_SECTION_DIGEST_DID_NOT_VERIFY);
        assertVerified(
                verifyForMaxSdkVersion(
                        "v1-sha1-sha256-manifest-and-sf-with-sha256-wrong-in-sf.apk", 17));
    }

    @Test
    public void testV1WithUnsupportedCharacterInZipEntryName() throws Exception {
        // Android Package Manager does not support ZIP entry names containing CR or LF
        assertVerificationFailure(
                verify("v1-only-with-cr-in-entry-name.apk"),
                Issue.JAR_SIG_UNNNAMED_MANIFEST_SECTION);
        assertVerificationFailure(
                verify("v1-only-with-lf-in-entry-name.apk"),
                Issue.JAR_SIG_UNNNAMED_MANIFEST_SECTION);
    }

    @Test
    public void testWeirdZipCompressionMethod() throws Exception {
        // Any ZIP compression method other than STORED is treated as DEFLATED by Android.
        // This APK declares compression method 21 (neither STORED nor DEFLATED) for CERT.RSA entry,
        // but the entry is actually Deflate-compressed.
        assertVerified(verify("weird-compression-method.apk"));
    }

    @Test
    public void testZipCompressionMethodMismatchBetweenLfhAndCd() throws Exception {
        // Android Package Manager ignores compressionMethod field in Local File Header and always
        // uses the compressionMethod from Central Directory instead.
        // In this APK, compression method of CERT.RSA is declared as STORED in Local File Header
        // and as DEFLATED in Central Directory. The entry is actually Deflate-compressed.
        assertVerified(verify("mismatched-compression-method.apk"));
    }

    @Test
    public void testV1SignedAttrs() throws Exception {
        String apk = "v1-only-with-signed-attrs.apk";
        assertVerificationFailure(
                verifyForMinSdkVersion(apk, AndroidSdkVersion.JELLY_BEAN_MR2),
                Issue.JAR_SIG_VERIFY_EXCEPTION);
        assertVerified(verifyForMinSdkVersion(apk, AndroidSdkVersion.KITKAT));

        apk = "v1-only-with-signed-attrs-signerInfo1-good-signerInfo2-good.apk";
        assertVerificationFailure(
                verifyForMinSdkVersion(apk, AndroidSdkVersion.JELLY_BEAN_MR2),
                Issue.JAR_SIG_VERIFY_EXCEPTION);
        assertVerified(verifyForMinSdkVersion(apk, AndroidSdkVersion.KITKAT));
    }

    @Test
    public void testV1SignedAttrsNotInDerOrder() throws Exception {
        // Android does not re-order SignedAttributes despite it being a SET OF. Pre-N, Android
        // treated them as SEQUENCE OF, meaning no re-ordering is necessary. From N onwards, it
        // treats them as SET OF, but does not re-encode into SET OF during verification if all
        // attributes parsed fine.
        assertVerified(verify("v1-only-with-signed-attrs-wrong-order.apk"));
        assertVerified(
                verify("v1-only-with-signed-attrs-signerInfo1-wrong-order-signerInfo2-good.apk"));
    }

    @Test
    public void testV1SignedAttrsMissingContentType() throws Exception {
        // SignedAttributes must contain ContentType. Pre-N, Android ignores this requirement.
        // Android N onwards rejects such APKs.
        String apk = "v1-only-with-signed-attrs-missing-content-type.apk";
        assertVerified(verifyForMaxSdkVersion(apk, AndroidSdkVersion.N - 1));
        assertVerificationFailure(verify(apk), Issue.JAR_SIG_VERIFY_EXCEPTION);
        // Assert that this issue fails verification of the entire signature block, rather than
        // skipping the broken SignerInfo. The second signer info SignerInfo verifies fine, but
        // verification does not get there.
        apk = "v1-only-with-signed-attrs-signerInfo1-missing-content-type-signerInfo2-good.apk";
        assertVerified(verifyForMaxSdkVersion(apk, AndroidSdkVersion.N - 1));
        assertVerificationFailure(verify(apk), Issue.JAR_SIG_VERIFY_EXCEPTION);
    }

    @Test
    public void testV1SignedAttrsWrongContentType() throws Exception {
        // ContentType of SignedAttributes must equal SignedData.encapContentInfo.eContentType.
        // Pre-N, Android ignores this requirement.
        // From N onwards, Android rejects such SignerInfos.
        String apk = "v1-only-with-signed-attrs-wrong-content-type.apk";
        assertVerified(verifyForMaxSdkVersion(apk, AndroidSdkVersion.N - 1));
        assertVerificationFailure(verify(apk), Issue.JAR_SIG_DID_NOT_VERIFY);
        // First SignerInfo does not verify on Android N and newer, but verification moves on to the
        // second SignerInfo, which verifies.
        apk = "v1-only-with-signed-attrs-signerInfo1-wrong-content-type-signerInfo2-good.apk";
        assertVerified(verifyForMaxSdkVersion(apk, AndroidSdkVersion.N - 1));
        assertVerified(verifyForMinSdkVersion(apk, AndroidSdkVersion.N));
        // Although the APK's signature verifies on pre-N and N+, we reject such APKs because the
        // APK's verification results in different verified SignerInfos (and thus potentially
        // different signing certs) between pre-N and N+.
        assertVerificationFailure(verify(apk), Issue.JAR_SIG_DID_NOT_VERIFY);
    }

    @Test
    public void testV1SignedAttrsMissingDigest() throws Exception {
        // Content digest must be present in SignedAttributes
        String apk = "v1-only-with-signed-attrs-missing-digest.apk";
        assertVerificationFailure(
                verifyForMaxSdkVersion(apk, AndroidSdkVersion.N - 1),
                Issue.JAR_SIG_VERIFY_EXCEPTION);
        assertVerificationFailure(
                verifyForMinSdkVersion(apk, AndroidSdkVersion.N), Issue.JAR_SIG_VERIFY_EXCEPTION);
        // Assert that this issue fails verification of the entire signature block, rather than
        // skipping the broken SignerInfo. The second signer info SignerInfo verifies fine, but
        // verification does not get there.
        apk = "v1-only-with-signed-attrs-signerInfo1-missing-digest-signerInfo2-good.apk";
        assertVerificationFailure(
                verifyForMaxSdkVersion(apk, AndroidSdkVersion.N - 1),
                Issue.JAR_SIG_VERIFY_EXCEPTION);
        assertVerificationFailure(
                verifyForMinSdkVersion(apk, AndroidSdkVersion.N), Issue.JAR_SIG_VERIFY_EXCEPTION);
    }

    @Test
    public void testV1SignedAttrsMultipleGoodDigests() throws Exception {
        // Only one content digest must be present in SignedAttributes
        String apk = "v1-only-with-signed-attrs-multiple-good-digests.apk";
        assertVerificationFailure(
                verifyForMaxSdkVersion(apk, AndroidSdkVersion.N - 1),
                Issue.JAR_SIG_PARSE_EXCEPTION);
        assertVerificationFailure(
                verifyForMinSdkVersion(apk, AndroidSdkVersion.N), Issue.JAR_SIG_PARSE_EXCEPTION);
        // Assert that this issue fails verification of the entire signature block, rather than
        // skipping the broken SignerInfo. The second signer info SignerInfo verifies fine, but
        // verification does not get there.
        apk = "v1-only-with-signed-attrs-signerInfo1-multiple-good-digests-signerInfo2-good.apk";
        assertVerificationFailure(
                verifyForMaxSdkVersion(apk, AndroidSdkVersion.N - 1),
                Issue.JAR_SIG_PARSE_EXCEPTION);
        assertVerificationFailure(
                verifyForMinSdkVersion(apk, AndroidSdkVersion.N), Issue.JAR_SIG_PARSE_EXCEPTION);
    }

    @Test
    public void testV1SignedAttrsWrongDigest() throws Exception {
        // Content digest in SignedAttributes does not match the contents
        String apk = "v1-only-with-signed-attrs-wrong-digest.apk";
        assertVerificationFailure(
                verifyForMaxSdkVersion(apk, AndroidSdkVersion.N - 1), Issue.JAR_SIG_DID_NOT_VERIFY);
        assertVerificationFailure(
                verifyForMinSdkVersion(apk, AndroidSdkVersion.N), Issue.JAR_SIG_DID_NOT_VERIFY);
        // First SignerInfo does not verify, but Android N and newer moves on to the second
        // SignerInfo, which verifies.
        apk = "v1-only-with-signed-attrs-signerInfo1-wrong-digest-signerInfo2-good.apk";
        assertVerificationFailure(
                verifyForMaxSdkVersion(apk, AndroidSdkVersion.N - 1), Issue.JAR_SIG_DID_NOT_VERIFY);
        assertVerified(verifyForMinSdkVersion(apk, AndroidSdkVersion.N));
    }

    @Test
    public void testV1SignedAttrsWrongSignature() throws Exception {
        // Signature over SignedAttributes does not verify
        String apk = "v1-only-with-signed-attrs-wrong-signature.apk";
        assertVerificationFailure(
                verifyForMaxSdkVersion(apk, AndroidSdkVersion.N - 1), Issue.JAR_SIG_DID_NOT_VERIFY);
        assertVerificationFailure(
                verifyForMinSdkVersion(apk, AndroidSdkVersion.N), Issue.JAR_SIG_DID_NOT_VERIFY);
        // First SignerInfo does not verify, but Android N and newer moves on to the second
        // SignerInfo, which verifies.
        apk = "v1-only-with-signed-attrs-signerInfo1-wrong-signature-signerInfo2-good.apk";
        assertVerificationFailure(
                verifyForMaxSdkVersion(apk, AndroidSdkVersion.N - 1), Issue.JAR_SIG_DID_NOT_VERIFY);
        assertVerified(verifyForMinSdkVersion(apk, AndroidSdkVersion.N));
    }

    @Test
    public void testSourceStampBlock_correctSignature() throws Exception {
        ApkVerifier.Result verificationResult = verify("valid-stamp.apk");
        // Verifies the signature of the APK.
        assertVerified(verificationResult);
        // Verifies the signature of source stamp.
        assertTrue(verificationResult.isSourceStampVerified());
    }

    @Test
    public void verifySourceStamp_correctSignature() throws Exception {
        ApkVerifier.Result verificationResult = verifySourceStamp("valid-stamp.apk");
        // Since the API is only verifying the source stamp the result itself should be marked as
        // verified.
        assertVerified(verificationResult);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFIED);

        // The source stamp can also be verified by platform version; confirm the verification works
        // using just the max signature scheme version supported by that platform version.
        verificationResult = verifySourceStamp("valid-stamp.apk", 18, 18);
        assertVerified(verificationResult);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFIED);

        verificationResult = verifySourceStamp("valid-stamp.apk", 24, 24);
        assertVerified(verificationResult);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFIED);

        verificationResult = verifySourceStamp("valid-stamp.apk", 28, 28);
        assertVerified(verificationResult);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFIED);
    }

    @Test
    public void testSourceStampBlock_signatureMissing() throws Exception {
        ApkVerifier.Result verificationResult = verify("stamp-without-block.apk");
        // A broken stamp should not block a signing scheme verified APK.
        assertVerified(verificationResult);
        assertSourceStampVerificationFailure(verificationResult, Issue.SOURCE_STAMP_SIG_MISSING);
    }

    @Test
    public void verifySourceStamp_signatureMissing() throws Exception {
        ApkVerifier.Result verificationResult = verifySourceStamp("stamp-without-block.apk");
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_NOT_VERIFIED);
        assertSourceStampVerificationFailure(verificationResult, Issue.SOURCE_STAMP_SIG_MISSING);
    }

    @Test
    public void testSourceStampBlock_certificateMismatch() throws Exception {
        ApkVerifier.Result verificationResult = verify("stamp-certificate-mismatch.apk");
        // A broken stamp should not block a signing scheme verified APK.
        assertVerified(verificationResult);
        assertSourceStampVerificationFailure(
                verificationResult,
                Issue.SOURCE_STAMP_CERTIFICATE_MISMATCH_BETWEEN_SIGNATURE_BLOCK_AND_APK);
    }

    @Test
    public void verifySourceStamp_certificateMismatch() throws Exception {
        ApkVerifier.Result verificationResult = verifySourceStamp("stamp-certificate-mismatch.apk");
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFICATION_FAILED);
        assertSourceStampVerificationFailure(
                verificationResult,
                Issue.SOURCE_STAMP_CERTIFICATE_MISMATCH_BETWEEN_SIGNATURE_BLOCK_AND_APK);
    }

    @Test
    public void testSourceStampBlock_v1OnlySignatureValidStamp() throws Exception {
        ApkVerifier.Result verificationResult = verify("v1-only-with-stamp.apk");
        assertVerified(verificationResult);
        assertTrue(verificationResult.isSourceStampVerified());
    }

    @Test
    public void verifySourceStamp_v1OnlySignatureValidStamp() throws Exception {
        ApkVerifier.Result verificationResult = verifySourceStamp("v1-only-with-stamp.apk");
        assertVerified(verificationResult);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFIED);

        // Confirm that the source stamp verification succeeds when specifying platform versions
        // that supported later signature scheme versions.
        verificationResult = verifySourceStamp("v1-only-with-stamp.apk", 28, 28);
        assertVerified(verificationResult);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFIED);

        verificationResult = verifySourceStamp("v1-only-with-stamp.apk", 24, 24);
        assertVerified(verificationResult);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFIED);
    }

    @Test
    public void testSourceStampBlock_v2OnlySignatureValidStamp() throws Exception {
        ApkVerifier.Result verificationResult = verify("v2-only-with-stamp.apk");
        assertVerified(verificationResult);
        assertTrue(verificationResult.isSourceStampVerified());
    }

    @Test
    public void verifySourceStamp_v2OnlySignatureValidStamp() throws Exception {
        ApkVerifier.Result verificationResult = verifySourceStamp("v2-only-with-stamp.apk");
        assertVerified(verificationResult);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFIED);

        // Confirm that the source stamp verification succeeds when specifying a platform version
        // that supports a later signature scheme version.
        verificationResult = verifySourceStamp("v2-only-with-stamp.apk", 28, 28);
        assertVerified(verificationResult);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFIED);
    }

    @Test
    public void testSourceStampBlock_v3OnlySignatureValidStamp() throws Exception {
        ApkVerifier.Result verificationResult = verify("v3-only-with-stamp.apk");
        assertVerified(verificationResult);
        assertTrue(verificationResult.isSourceStampVerified());
    }

    @Test
    public void verifySourceStamp_v3OnlySignatureValidStamp() throws Exception {
        ApkVerifier.Result verificationResult = verifySourceStamp("v3-only-with-stamp.apk");
        assertVerified(verificationResult);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFIED);
    }

    @Test
    public void testSourceStampBlock_apkHashMismatch_v1SignatureScheme() throws Exception {
        ApkVerifier.Result verificationResult = verify("stamp-apk-hash-mismatch-v1.apk");
        // A broken stamp should not block a signing scheme verified APK.
        assertVerified(verificationResult);
        assertSourceStampVerificationFailure(verificationResult, Issue.SOURCE_STAMP_DID_NOT_VERIFY);
    }

    @Test
    public void verifySourceStamp_apkHashMismatch_v1SignatureScheme() throws Exception {
        ApkVerifier.Result verificationResult = verifySourceStamp("stamp-apk-hash-mismatch-v1.apk");
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFICATION_FAILED);
        assertSourceStampVerificationFailure(verificationResult, Issue.SOURCE_STAMP_DID_NOT_VERIFY);
    }

    @Test
    public void testSourceStampBlock_apkHashMismatch_v2SignatureScheme() throws Exception {
        ApkVerifier.Result verificationResult = verify("stamp-apk-hash-mismatch-v2.apk");
        // A broken stamp should not block a signing scheme verified APK.
        assertVerified(verificationResult);
        assertSourceStampVerificationFailure(verificationResult, Issue.SOURCE_STAMP_DID_NOT_VERIFY);
    }

    @Test
    public void verifySourceStamp_apkHashMismatch_v2SignatureScheme() throws Exception {
        ApkVerifier.Result verificationResult = verifySourceStamp("stamp-apk-hash-mismatch-v2.apk");
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFICATION_FAILED);
        assertSourceStampVerificationFailure(verificationResult, Issue.SOURCE_STAMP_DID_NOT_VERIFY);
    }

    @Test
    public void testSourceStampBlock_apkHashMismatch_v3SignatureScheme() throws Exception {
        ApkVerifier.Result verificationResult = verify("stamp-apk-hash-mismatch-v3.apk");
        // A broken stamp should not block a signing scheme verified APK.
        assertVerified(verificationResult);
        assertSourceStampVerificationFailure(verificationResult, Issue.SOURCE_STAMP_DID_NOT_VERIFY);
    }

    @Test
    public void verifySourceStamp_apkHashMismatch_v3SignatureScheme() throws Exception {
        ApkVerifier.Result verificationResult = verifySourceStamp("stamp-apk-hash-mismatch-v3.apk");
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFICATION_FAILED);
        assertSourceStampVerificationFailure(verificationResult, Issue.SOURCE_STAMP_DID_NOT_VERIFY);
    }

    @Test
    public void testSourceStampBlock_malformedSignature() throws Exception {
        ApkVerifier.Result verificationResult = verify("stamp-malformed-signature.apk");
        // A broken stamp should not block a signing scheme verified APK.
        assertVerified(verificationResult);
        assertSourceStampVerificationFailure(
                verificationResult, Issue.SOURCE_STAMP_MALFORMED_SIGNATURE);
    }

    @Test
    public void verifySourceStamp_malformedSignature() throws Exception {
        ApkVerifier.Result verificationResult = verifySourceStamp("stamp-malformed-signature.apk");
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFICATION_FAILED);
        assertSourceStampVerificationFailure(
                verificationResult, Issue.SOURCE_STAMP_MALFORMED_SIGNATURE);
    }

    @Test
    public void verifySourceStamp_expectedDigestMatchesActual() throws Exception {
        // The ApkVerifier provides an API to specify the expected certificate digest; this test
        // verifies that the test runs through to completion when the actual digest matches the
        // provided value.
        ApkVerifier.Result verificationResult = verifySourceStamp("v3-only-with-stamp.apk",
                RSA_2048_CERT_SHA256_DIGEST);
        assertVerified(verificationResult);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFIED);
    }

    @Test
    public void verifySourceStamp_expectedDigestMismatch() throws Exception {
        // If the caller requests source stamp verification with an expected cert digest that does
        // not match the actual digest in the APK the verifier should report the mismatch.
        ApkVerifier.Result verificationResult = verifySourceStamp("v3-only-with-stamp.apk",
                EC_P256_CERT_SHA256_DIGEST);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.CERT_DIGEST_MISMATCH);
        assertSourceStampVerificationFailure(verificationResult,
                Issue.SOURCE_STAMP_EXPECTED_DIGEST_MISMATCH);
    }

    @Test
    public void verifySourceStamp_validStampLineage() throws Exception {
        ApkVerifier.Result verificationResult = verifySourceStamp("stamp-lineage-valid.apk");
        assertVerified(verificationResult);
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFIED);
    }

    @Test
    public void verifySourceStamp_invalidStampLineage() throws Exception {
        ApkVerifier.Result verificationResult = verifySourceStamp("stamp-lineage-invalid.apk");
        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFICATION_FAILED);
        assertSourceStampVerificationFailure(verificationResult,
                Issue.SOURCE_STAMP_POR_CERT_MISMATCH);
    }

    @Test
    public void verifySourceStamp_noTimestamp_returnsDefaultValue() throws Exception {
        // A timestamp attribute was added to the source stamp, but verification of APKs that were
        // generated prior to the addition of the timestamp should still complete successfully,
        // returning a default value of 0 for the timestamp.
        ApkVerifier.Result verificationResult = verifySourceStamp("v3-only-with-stamp.apk");

        assertTrue(verificationResult.isSourceStampVerified());
        assertEquals(
                "A value of 0 should be returned for the timestamp when the attribute is not "
                        + "present",
                0, verificationResult.getSourceStampInfo().getTimestampEpochSeconds());
    }

    @Test
    public void verifySourceStamp_validTimestamp_returnsExpectedValue() throws Exception {
        // Once an APK is signed with a source stamp that contains a valid value for the timestamp
        // attribute, verification of the source stamp should result in the same value for the
        // timestamp returned to the verifier.
        ApkVerifier.Result verificationResult = verifySourceStamp(
                "stamp-valid-timestamp-value.apk");

        assertTrue(verificationResult.isSourceStampVerified());
        assertEquals(1644886584, verificationResult.getSourceStampInfo().getTimestampEpochSeconds());
    }

    @Test
    public void verifySourceStamp_validTimestampLargerBuffer_returnsExpectedValue()
            throws Exception {
        // The source stamp timestamp attribute value is expected to be written to an 8 byte buffer
        // as a little-endian long; while a larger buffer will not result in an error, any
        // additional space after the buffer's initial 8 bytes will be ignored. This test verifies a
        // valid timestamp value written to the first 8 bytes of a 16 byte buffer can still be read
        // successfully.
        ApkVerifier.Result verificationResult = verifySourceStamp(
                "stamp-valid-timestamp-16-byte-buffer.apk");

        assertTrue(verificationResult.isSourceStampVerified());
        assertEquals(1645126786,
                verificationResult.getSourceStampInfo().getTimestampEpochSeconds());
    }

    @Test
    public void verifySourceStamp_invalidTimestampValueEqualsZero_verificationFails()
            throws Exception {
        // If the source stamp timestamp attribute exists and is <= 0, then a warning should be
        // reported to notify the caller to the invalid attribute value. This test verifies a
        // a warning is reported when the timestamp attribute value is 0.
        ApkVerifier.Result verificationResult = verifySourceStamp(
                "stamp-invalid-timestamp-value-zero.apk");

        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFICATION_FAILED);
        assertSourceStampVerificationFailure(verificationResult,
                Issue.SOURCE_STAMP_INVALID_TIMESTAMP);
    }

    @Test
    public void verifySourceStamp_invalidTimestampValueLessThanZero_verificationFails()
            throws Exception {
        // If the source stamp timestamp attribute exists and is <= 0, then a warning should be
        // reported to notify the caller to the invalid attribute value. This test verifies a
        // a warning is reported when the timestamp attribute value is < 0.
        ApkVerifier.Result verificationResult = verifySourceStamp(
                "stamp-invalid-timestamp-value-less-than-zero.apk");

        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFICATION_FAILED);
        assertSourceStampVerificationFailure(verificationResult,
                Issue.SOURCE_STAMP_INVALID_TIMESTAMP);
    }

    @Test
    public void verifySourceStamp_invalidTimestampZeroInFirst8BytesOfBuffer_verificationFails()
            throws Exception {
        // The source stamp's timestamp attribute value is expected to be written to the first 8
        // bytes of the attribute's value buffer; if a larger buffer is used and the timestamp
        // value is not written as a little-endian long to the first 8 bytes of the buffer, then
        // an error should be reported for the timestamp attribute since the rest of the buffer will
        // be ignored.
        ApkVerifier.Result verificationResult = verifySourceStamp(
                "stamp-timestamp-in-last-8-of-16-byte-buffer.apk");

        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFICATION_FAILED);
        assertSourceStampVerificationFailure(verificationResult,
                Issue.SOURCE_STAMP_INVALID_TIMESTAMP);
    }


    @Test
    public void verifySourceStamp_intTimestampValue_verificationFails() throws Exception {
        // Since the source stamp timestamp attribute value is a long, an attribute value with
        // insufficient space to hold a long value should result in a warning reported to the user.
        ApkVerifier.Result verificationResult = verifySourceStamp(
                "stamp-int-timestamp-value.apk");

        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFICATION_FAILED);
        assertSourceStampVerificationFailure(verificationResult,
                Issue.SOURCE_STAMP_MALFORMED_ATTRIBUTE);
    }

    @Test
    public void verifySourceStamp_modifiedTimestampValue_verificationFails() throws Exception {
        // The source stamp timestamp attribute is part of the block's signed data; this test
        // verifies if the value of the timestamp in the stamp block is modified then verification
        // of the source stamp should fail.
        ApkVerifier.Result verificationResult = verifySourceStamp(
                "stamp-valid-timestamp-value-modified.apk");

        assertSourceStampVerificationStatus(verificationResult,
                SourceStampVerificationStatus.STAMP_VERIFICATION_FAILED);
        assertSourceStampVerificationFailure(verificationResult,
                Issue.SOURCE_STAMP_DID_NOT_VERIFY);
    }

    @Test
    public void apkVerificationIssueAdapter_verifyAllBaseIssuesMapped() throws Exception {
        Field[] fields = ApkVerificationIssue.class.getFields();
        StringBuilder msg = new StringBuilder();
        for (Field field : fields) {
            // All public static int fields in the ApkVerificationIssue class should be issue IDs;
            // if any are added that are not intended as IDs a filter set should be applied to this
            // test.
            if (Modifier.isStatic(field.getModifiers()) && field.getType() == int.class) {
                if (!ApkVerifier.ApkVerificationIssueAdapter
                        .sVerificationIssueIdToIssue.containsKey(field.get(null))) {
                    if (msg.length() > 0) {
                        msg.append('\n');
                    }
                    msg.append(
                            "A mapping is required from ApkVerificationIssue." + field.getName()
                                    + " to an ApkVerifier.Issue in ApkVerificationIssueAdapter");
                }
            }
        }
        if (msg.length() > 0) {
            fail(msg.toString());
        }
    }

    @Test
    public void verifySignature_negativeModulusConscryptProvider() throws Exception {
        Provider conscryptProvider = null;
        try {
            conscryptProvider = new org.conscrypt.OpenSSLProvider();
            Security.insertProviderAt(conscryptProvider, 1);
            assertVerified(verify("v1v2v3-rsa-2048-negmod-in-cert.apk"));
        } catch (UnsatisfiedLinkError e) {
            // If the library for conscrypt is not available then skip this test.
            return;
        } finally {
            if (conscryptProvider != null) {
                Security.removeProvider(conscryptProvider.getName());
            }
        }
    }

    @Test
    public void verifyV31_rotationTarget34_containsExpectedSigners() throws Exception {
        // This test verifies an APK targeting a specific SDK version for rotation properly reports
        // that version for the rotated signer in the v3.1 block, and all other signing blocks
        // use the original signing key. The target is set to 10000 to prevent test failures when
        // SDK version 34 is set as the development release.
        ApkVerifier.Result result = verify("v31-rsa-2048_2-tgt-10000-1-tgt-28.apk");

        assertVerified(result);
        assertResultContainsSigners(result, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        assertV31SignerTargetsMinApiLevel(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME, 10000);
    }

    @Test
    public void verifyV31_missingStrippingAttr_warningReported() throws Exception {
        // The v3.1 signing block supports targeting SDK versions; to protect against these target
        // versions being modified the v3 signer contains a stripping protection attribute with the
        // SDK version on which rotation should be applied. This test verifies a warning is reported
        // when this attribute is not present in the v3 signer.
        ApkVerifier.Result result = verify("v31-tgt-33-no-v3-attr.apk");

        assertVerificationWarning(result, Issue.V31_ROTATION_MIN_SDK_ATTR_MISSING);
    }

    @Test
    public void verifyV31_strippingAttrMismatch_errorReportedOnSupportedVersions()
            throws Exception {
        // This test verifies if the stripping protection attribute does not properly match the
        // minimum SDK version on which rotation is supported then the APK should fail verification.
        ApkVerifier.Result result = verify("v31-tgt-34-v3-attr-value-33.apk");
        assertVerificationFailure(result, Issue.V31_ROTATION_MIN_SDK_MISMATCH);

        // SDK versions that do not support v3.1 should ignore the stripping protection attribute
        // and the v3.1 signing block.
        result = verifyForMaxSdkVersion("v31-tgt-34-v3-attr-value-33.apk",
                V3SchemeConstants.MIN_SDK_WITH_V31_SUPPORT - 1);
        assertVerified(result);
    }

    @Test
    public void verifyV31_missingV31Block_errorReportedOnSupportedVersions() throws Exception {
        // This test verifies if the stripping protection attribute contains a value for rotation
        // but a v3.1 signing block was not found then the APK should fail verification.
        ApkVerifier.Result result = verify("v31-block-stripped-v3-attr-value-33.apk");
        assertVerificationFailure(result, Issue.V31_BLOCK_MISSING);

        // SDK versions that do not support v3.1 should ignore the stripping protection attribute
        // and the v3.1 signing block.
        result = verifyForMaxSdkVersion("v31-block-stripped-v3-attr-value-33.apk",
                V3SchemeConstants.MIN_SDK_WITH_V31_SUPPORT - 1);
        assertVerified(result);
    }

    @Test
    public void verifyV31_v31BlockWithoutV3Block_reportsError() throws Exception {
        // A v3.1 block must always exist alongside a v3.0 block; if an APK's minSdkVersion is the
        // same as the version supporting rotation then it should be written to a v3.0 block.
        ApkVerifier.Result result = verify("v31-tgt-33-no-v3-block.apk");
        assertVerificationFailure(result, Issue.V31_BLOCK_FOUND_WITHOUT_V3_BLOCK);
    }

    @Test
    public void verifyV31_rotationTargetsDevRelease_resultReportsDevReleaseFlag() throws Exception {
        // Development releases use the SDK version of the previous release until the SDK is
        // finalized. In order to only target the development release and later, the v3.1 signature
        // scheme supports targeting development releases such that the SDK version X will install
        // on a device running X with the system property ro.build.version.codename set to a new
        // development codename (eg T); a release platform will have this set to "REL", and the
        // platform will ignore the v3.1 signer if the minSdkVersion is X and the codename is "REL".
        // The target is set to 10000 to prevent test failures when SDK version 34 is set as the
        // development release.
        ApkVerifier.Result result = verify("v31-rsa-2048_2-tgt-10000-dev-release.apk");

        assertVerified(result);
        assertV31SignerTargetsMinApiLevel(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME, 10000);
        assertEquals(1, result.getV31SchemeSigners().size());
        assertTrue(result.getV31SchemeSigners().get(0).getRotationTargetsDevRelease());
        assertResultContainsSigners(result, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void verifyV3_v3RotatedSignerTargetsDevRelease_warningReported() throws Exception {
        // While a v3.1 signer can target a development release, v3.0 does not support the same
        // attribute since it is only intended for v3.1 with v3.0 using the original signer. This
        // test verifies a warning is reported if an APK has this flag set on a v3.0 signer since it
        // will be ignored by the platform.
        ApkVerifier.Result result = verify("v3-rsa-2048_2-tgt-dev-release.apk");

        assertVerificationWarning(result, Issue.V31_ROTATION_TARGETS_DEV_RELEASE_ATTR_ON_V3_SIGNER);
    }

    @Test
    public void verifyV31_rotationTargets34_resultContainsExpectedLineage() throws Exception {
        // During verification of the v3.1 and v3.0 signing blocks, ApkVerifier will set the
        // signing certificate lineage in the Result object; this test verifies a null lineage from
        // a v3.0 signer does not overwrite a valid lineage from a v3.1 signer.
        ApkVerifier.Result result = verify("v31-rsa-2048_2-tgt-34-1-tgt-28.apk");

        assertNotNull(result.getSigningCertificateLineage());
        SigningCertificateLineageTest.assertLineageContainsExpectedSigners(
                result.getSigningCertificateLineage(), FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void verify31_minSdkVersionT_resultSuccessfullyVerified() throws Exception {
        // When a min-sdk-version of 33 is explicitly specified, apksig will behave the same as a
        // device running this API level and only verify a v3.1 signature if it exists. This test
        // verifies this v3.1 signature is sufficient to report the APK as verified.
        ApkVerifier.Result result = verifyForMinSdkVersion("v31-rsa-2048_2-tgt-33-1-tgt-28.apk",
                33);

        assertVerified(result);
        assertTrue(result.isVerifiedUsingV31Scheme());
    }

    @Test
    public void verify31_minSdkVersionTTargetSdk30_resultSuccessfullyVerified() throws Exception {
        // This test verifies when a min-sdk-version of 33 is specified and the APK targets API
        // level 30 or later, the v3.1 signature is sufficient to report the APK meets the
        // requirement of a minimum v2 signature.
        ApkVerifier.Result result = verifyForMinSdkVersion(
                "v31-ec-p256-2-tgt-33-1-tgt-28-targetSdk-30.apk", 33);

        assertVerified(result);
        assertTrue(result.isVerifiedUsingV31Scheme());
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_originalSignerAndHybridBlock_verifies() throws Exception {
        // The new hybrid block allows a developer to begin the transition to PQC signing with a
        // hybrid block that protects the APK with both the established classical signature
        // algorithms along with the newly standardized ML-DSA PQC algorithm. This test verifies
        // an APK signed with the new hybrid block targeting the development release for Android C
        // and the original signer in the v3.0 block can be successfully verified.
        // TODO(b/462818872): Switch to the Bouncy Castle provider when the tree is updated with
        // a new version that supports ML-DSA.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verify("v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");

            assertVerified(result);
            assertResultContainsV32Signers(
                    result,
                    SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            assertResultContainsSigners(result, FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verify32_v3OriginalV31RotatedV32Hybrid_verifies() throws Exception {
        // When an APK's signing key is rotated, the rotated key is typically used to sign the v3.1
        // block with the original key used to sign the v3.0 block. When transitioning to PQC
        // signing with the v3.2 hybrid block, the rotated key will attest to both hybrid signing
        // keys in the corresponding hybrid signing configs. This test verifies an APK signed with
        // a v3.0, v3.1, and v3.2 block successfully verifies.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result =
                    verify("v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk");

            assertVerified(result);
            assertResultContainsV32Signers(
                    result,
                    THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            assertResultContainsSigners(
                    result,
                    FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                    SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_hybridBlockOnlyOneSigner_fails() throws Exception {
        // The hybrid block requires two signers targeting a platform release; this test verifies
        // if the hybrid block only has a single signer, an error is reported.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verify("v32-mldsa-only-hybrid-sig-v3-rsa-2048.apk");

            assertVerificationFailure(result, Issue.V32_MISSING_DUAL_SIGNERS);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_hybridBlockTwoClassicalSigners_fails() throws Exception {
        // The hybrid block requires one classical and one PQC signer targeting a platform release;
        // this test verifies if a hybrid block contains two classical signers, an error is
        // reported.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verify("v32-two-classical-sigs-v3-rsa-2048.apk");

            assertVerificationFailure(result, Issue.V32_INCORRECT_ALGORITHM_PAIR);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_hybridBlockTwoPqcSigners_fails() throws Exception {
        // The hybrid block requires one classical and one PQC signer targeting a platform release;
        // this test verifies if a hybrid block contains two PQC signers, an error is reported.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verify("v32-two-pqc-sigs-v3-rsa-2048.apk");

            assertVerificationFailure(result, Issue.V32_INCORRECT_ALGORITHM_PAIR);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_hybridSignersTargetDifferentSdkRanges_fails() throws Exception {
        // The hybrid block requires each signer to target the same SDK range; this test verifies if
        // the signers target different SDK ranges, an error is reported.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verify("v32-diff-target-sdk-range-v3-rsa-2048.apk");

            assertVerificationFailure(result, Issue.V32_SIG_INCONSISTENT_SDK_TARGETING);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_hybridSignersDifferentNumberOfSignersInLineage_fails() throws Exception {
        // The hybrid block requires each signer to have the same signing history; this test
        // verifies if the number of signers in the lineage between the two signers is different,
        // an error is reported.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verify("v32-diff-num-sigs-in-lineage-v3-rsa-2048.apk");

            assertVerificationFailure(result, Issue.V32_SIG_LINEAGE_MISMATCH_NUMBER_OF_CERTS);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_hybridSignersDifferentSignersInLineage_fails() throws Exception {
        // The hybrid block requires each signer to have the same signing history; this test
        // verifies if lineage size is the same but the signers in the lineage are different between
        // the two hybrid signers, an error is reported.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verify("v32-diff-sigs-in-lineage-v3-rsa-2048.apk");

            assertVerificationFailure(result, Issue.V32_SIG_LINEAGE_MISMATCH_IN_HISTORY);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_hybridSignersDifferentCapabilitiesInLineage_fails() throws Exception {
        // The hybrid block requires each signer to have the same signing history and capabilities
        // assigned to each of the previous signers. This test verifies if the lineage has all the
        // same previous signers but different capabilities granted to them, an error is reported.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verify("v32-diff-caps-in-lineage-v3-rsa-2048.apk");

            assertVerificationFailure(result, Issue.V32_SIG_LINEAGE_MISMATCH_IN_CAPABILITIES);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    public void verifyV32_V3OriginalV32HybridBlockStripped_fails() throws Exception {
        // The v3 and v3.1 blocks have an additional attribute that notes the minSdkVersion that the
        // v3.2 block is targeting; if the v3.2 block is stripped, then the platform should detect
        // this from the additional attribute and block the install. This test verifies that a
        // stripped v3.2 block is reported when the additional attribute is present in the v3.0
        // block.
        ApkVerifier.Result result = verify("v32-sig-stripped-v3-rsa-2048.apk");

        assertVerificationFailure(result, Issue.V32_BLOCK_MISSING);
    }

    @Test
    public void verifyV32_V3OriginalV31RotatedV32HybridBlockStripped_fails() throws Exception {
        // The v3 and v3.1 blocks have an additional attribute that notes the minSdkVersion that the
        // v3.2 block is targeting; if the v3.2 block is stripped, then the platform should detect
        // this from the additional attribute and block the install. This test verifies that a
        // stripped v3.2 block is reported when the additional attribute is present in the v3.1
        // block.
        ApkVerifier.Result result = verify("v32-sig-stripped-v31-rsa-2048_2-v3-rsa-2048.apk");

        assertVerificationFailure(result, Issue.V32_BLOCK_MISSING);
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_v32MismatchMaxSdkTargetInHybridBlock_fails() throws Exception {
        // The v3.2 block must have both signers targeting the same SDK range; if the max SDK
        // version is different between the signers, verification should fail.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result =
                    verify("v32-min-max-tgt-above-platform-max-mismatch-v3-rsa-2048.apk");

            assertVerificationFailure(result, Issue.V32_SIG_INCONSISTENT_SDK_TARGETING);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_v32MismatchMaxSdkAttributeInV31Block_fails() throws Exception {
        // The v3.2 block is intended as a transition to single signer PQC signing, so it is
        // expected that the block will only target a subset of SDK releases, then a new single
        // signer config will target all later releases. The max SDK version targeted by both
        // signers in the hybrid block is also written as an additional attribute to the v3.0 and
        // v3.1 blocks to ensure it is not modified; this test verifies modification of this
        // value is detected and reported by the verifier.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result =
                    verify("v32-min-max-tgt-above-platform-v31-v3-max-attr-mismatch.apk");

            assertVerificationFailure(result, Issue.V32_HYBRID_MAX_SDK_MISMATCH);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_v32MismatchMinSdkAttributeInV31Block_fails() throws Exception {
        // The v3.0 / v3.1 blocks should have a stripping / tamper protection attributes with the
        // minimum and maximum SDK versions being targeted by the v3.2 block. If the minimum SDK
        // version in the attribute does not match the actual minimum SDK version targeted by the
        // v3.2 block, then the verifier should report that the install will fail.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result =
                    verify("v32-min-max-tgt-above-platform-v31-v3-min-attr-mismatch.apk");

            assertVerificationFailure(result, Issue.V32_HYBRID_MIN_SDK_MISMATCH);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_v32MissingMinSdkAttributeInV31BlockMaxAttrPresent_fails()
            throws Exception {
        // Some APKs may not have the max SDK version attribute in the v3.0 / v3.1 blocks; in these
        // cases, it is assumed the v3.2 block is targeting all later platform releases. However, if
        // the maximum SDK version attribute is present without the minimum SDK version attribute,
        // then the verifier should report the failure since the platform cannot infer the expected
        // minimum SDK version targeted by the v3.2 block.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result =
                    verify("v32-min-max-tgt-above-platform-v31-v3-min-attr-missing.apk");

            assertVerificationFailure(result, Issue.V32_HYBRID_MAX_WITHOUT_MIN_SDK_ATTR);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_v32MinMaxSdkAttributeInV31BlockValid_succeeds() throws Exception {
        // When an APK is signed with the v3.2 block and the minimum and maximum SDK versions
        // targeted by the hybrid signers are properly reflected in the corresponding attributes in
        // the v3.0 / v3.1 signers, the install should succeed.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result =
                    verify("v32-mldsa-rsa-2048_2-v3-rsa-2048-min-max-strip-attr-valid.apk");

            assertVerified(result);
            assertResultContainsV32Signers(
                    result,
                    SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            assertResultContainsSigners(result, FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_onlyHybridBlockMinSdk37_verifies() throws Exception {
        // An APK targeting SDK 37+ is allowed to be signed exclusively with a v3.2 hybrid block.
        // This test verifies that such an APK is accepted, is verified using the v3.2 scheme, and
        // that both the classical and PQC signers are reported as verified signing certificates.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verify("v32-only-minSdk37.apk");

            assertVerified(result);
            assertTrue(result.isVerifiedUsingV32Scheme());
            assertFalse(result.isVerifiedUsingV3Scheme());
            assertFalse(result.isVerifiedUsingV31Scheme());
            assertFalse(result.isVerifiedUsingV2Scheme());
            assertFalse(result.isVerifiedUsingV1Scheme());
            assertResultContainsV32Signers(
                    result,
                    FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV32_onlyHybridBlockTargetingPre37_fails() throws Exception {
        // When an APK is signed only with a v3.2 hybrid block but targets a platform release
        // prior to SDK version 37, signature verification must fail because pre-37 platforms
        // do not support the v3.2 hybrid scheme and require a previous signature scheme.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verifyForMinSdkVersion("v32-only-minSdk37.apk", 28);

            assertVerificationFailure(result, Issue.JAR_SIG_NO_MANIFEST);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV3_pqcSignerInV30Block_fails() throws Exception {
        // Standalone PQC signers are not currently supported by the platform in the v3.0
        // signing block; PQC signing is only permitted in the v3.2 hybrid block.
        // The APK used as the base for the next three single PQC signer tests has a minSdkVersion
        // of 37, so they should continue to fail once single PQC signing is supported since the
        // minimum SDK version would not support this PQC signature.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verify("v3-only-mldsa.apk");

            assertVerificationFailure(result, Issue.V3_PQC_SIGNER_NOT_SUPPORTED);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV31_rotatedPqcSignerInV31Block_fails() throws Exception {
        // Standalone PQC signers are not supported in the v3.1 key rotation block;
        // rotation to a PQC key must be performed through the v3.2 hybrid block.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verify("v31-mldsa-v3-rsa-2048.apk");

            assertVerificationFailure(result, Issue.V3_PQC_SIGNER_NOT_SUPPORTED);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void verifyV2_pqcSignerInV2Block_fails() throws Exception {
        // Similar to the tests above, standalone PQC signers are not yet supported in the v2 block.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkVerifier.Result result = verify("v2-only-mldsa.apk");

            assertVerificationFailure(result, Issue.V2_SIG_UNSUPPORTED_PQC_ALGORITHM);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    public void verify41_v41DigestMismatchedWithV31_reportsError() throws Exception {
        // This test verifies a digest mismatch between the v4.1 signature and the v3.1 signature
        // is properly reported during v4 signature verification.
        ApkVerifier.Result result = verifyWithV4Signature("v41-digest-mismatched-with-v31.apk",
                "v41-digest-mismatched-with-v31.apk.idsig");

        assertVerificationFailure(result, Issue.V4_SIG_V2_V3_DIGESTS_MISMATCH);
    }

    @Test
    public void verifyV42_originalSignerAndHybridBlock_verifiesAndWarnsOnSdk37() throws Exception {
        File idsigFile =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                        Integer.MAX_VALUE);

        ApkVerifier.Result result =
                verifyWithV4SignatureFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", idsigFile, null);

        assertVerified(result);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV32Scheme());
        assertTrue(result.isVerifiedUsingV4Scheme());
        assertTrue(result.isVerifiedUsingV42ExtensionRegion());
        assertFalse(result.isV4DefaultSignerPlaceholder());
        assertEquals(1, result.getV42Entries().size());
        assertEquals(
                V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                result.getV42Entries().get(0).getBlockId());
        assertVerificationWarning(result, Issue.V42_SIG_HYBRID_TARGETS_SDK_37);
    }

    @Test
    public void verifyV42_onlyHybridBlockMinSdk37_verifiesWithPlaceholderDefaultSigner()
            throws Exception {
        File idsigFile =
                generateV42IdsigFile(
                        "v32-only-minSdk37.apk",
                        null,
                        null,
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                        Integer.MAX_VALUE);

        ApkVerifier.Result result =
                verifyWithV4SignatureFile("v32-only-minSdk37.apk", idsigFile, null);

        assertVerified(result);
        assertTrue(result.isVerifiedUsingV32Scheme());
        assertTrue(result.isVerifiedUsingV4Scheme());
        assertTrue(result.isVerifiedUsingV42ExtensionRegion());
        assertTrue(result.isV4DefaultSignerPlaceholder());
        assertTrue(result.getV4SchemeSigners().isEmpty());
        assertEquals(1, result.getV42Entries().size());
        assertEquals(2, result.getV42Entries().get(0).getSigners().size());
        assertResultContainsV32Signers(
                result,
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void verifyV42_onlyHybridBlockMinSdk37_rejectsRealDefaultV4Signer() throws Exception {
        // A V3.2-only APK has neither V3.0 nor V2 verified, so a real (non-placeholder) default V4
        // signer cannot be cross-checked and must fail even when the V4.2 extension entry is valid.
        File placeholderIdsigFile =
                generateV42IdsigFile(
                        "v32-only-minSdk37.apk",
                        null,
                        null,
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                        Integer.MAX_VALUE);
        assertVerified(
                verifyWithV4SignatureFile("v32-only-minSdk37.apk", placeholderIdsigFile, null));

        byte[] apkBytes = Resources.toByteArray(getClass(), "v32-only-minSdk37.apk");
        byte[] bogusDigest = sha256("bogus-apk-digest".getBytes(StandardCharsets.UTF_8));
        File foreignDefaultIdsigFile =
                replaceDefaultV4Signer(
                        placeholderIdsigFile,
                        apkBytes.length,
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        bogusDigest);

        ApkVerifier.Result result =
                verifyWithV4SignatureFile("v32-only-minSdk37.apk", foreignDefaultIdsigFile, null);

        assertFalse(result.isVerifiedUsingV2Scheme());
        assertFalse(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV32Scheme());
        assertFalse(result.isV4DefaultSignerPlaceholder());
        assertVerificationFailure(result, Issue.V4_SIG_V2_V3_SIGNERS_MISMATCH);
    }

    @Test
    public void verifyV42_v2AndV32WithV2Skipped_rejectsRealDefaultV4Signer() throws Exception {
        // Build an APK with V2 + V3.2 (no V3.0). When verified at minSdk >= 37 (default
        // !mVerifyAllSignatures), V2 is skipped so neither V3.0 nor V2 is verified. A placeholder
        // default V4 signer must still verify, whereas a real (non-placeholder) default V4 signer
        // cannot be cross-checked and must be rejected.
        enableMlDsaForTest();
        byte[] rawApkBytes = Resources.toByteArray(ApkSignerTest.class, "original.apk");
        DataSource rawApk = DataSources.asDataSource(ByteBuffer.wrap(rawApkBytes));
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(rawApk);
        DataSource beforeCentralDir = rawApk.slice(0, zipSections.getZipCentralDirectoryOffset());
        DataSource centralDir =
                rawApk.slice(
                        zipSections.getZipCentralDirectoryOffset(),
                        zipSections.getZipCentralDirectorySizeBytes());
        ByteBuffer eocdBuf =
                rawApk.getByteBuffer(
                        zipSections.getZipEndOfCentralDirectoryOffset(),
                        (int) (rawApk.size() - zipSections.getZipEndOfCentralDirectoryOffset()));

        ApkSigningBlockUtils.SignerConfig v2Sc =
                buildApkSigningBlockSignerConfig(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigningBlockUtils.SignerConfig v32ClassicalSc =
                buildApkSigningBlockSignerConfig(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        v32ClassicalSc.minSdkVersion = V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT;
        v32ClassicalSc.maxSdkVersion = Integer.MAX_VALUE;
        ApkSigningBlockUtils.SignerConfig v32PqcSc =
                buildApkSigningBlockSignerConfig(ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
        v32PqcSc.minSdkVersion = V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT;
        v32PqcSc.maxSdkVersion = Integer.MAX_VALUE;

        ApkSigningBlockUtils.SigningSchemeBlockAndDigests v2Block =
                com.android.apksig.internal.apk.v2.V2SchemeSigner.generateApkSignatureSchemeV2Block(
                        RunnablesExecutor.SINGLE_THREADED,
                        beforeCentralDir,
                        centralDir,
                        DataSources.asDataSource(eocdBuf.slice()),
                        Collections.singletonList(v2Sc),
                        /* v3SigningEnabled= */ false);
        ApkSigningBlockUtils.SigningSchemeBlockAndDigests v32Block =
                new com.android.apksig.internal.apk.v3.V3SchemeSigner.Builder(
                                beforeCentralDir,
                                centralDir,
                                DataSources.asDataSource(eocdBuf.slice()),
                                Arrays.asList(v32ClassicalSc, v32PqcSc))
                        .setBlockId(V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID)
                        .build()
                        .generateApkSignatureSchemeV3BlockAndDigests();
        byte[] apkSigningBlock =
                ApkSigningBlockUtils.generateApkSigningBlock(
                        Arrays.asList(v2Block.signingSchemeBlock, v32Block.signingSchemeBlock));
        ByteBuffer updatedEocd = eocdBuf.duplicate();
        updatedEocd.order(java.nio.ByteOrder.LITTLE_ENDIAN);
        com.android.apksig.internal.zip.ZipUtils.setZipEocdCentralDirectoryOffset(
                updatedEocd, zipSections.getZipCentralDirectoryOffset() + apkSigningBlock.length);
        File v2AndV32Apk = mTemporaryFolder.newFile();
        try (FileOutputStream out = new FileOutputStream(v2AndV32Apk)) {
            beforeCentralDir.feed(
                    0, beforeCentralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            out.write(apkSigningBlock);
            centralDir.feed(
                    0, centralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            byte[] eocdBytes = new byte[updatedEocd.remaining()];
            updatedEocd.get(eocdBytes);
            out.write(eocdBytes);
        }

        // Confirm the constructed APK has a valid V2 block and no V3.0 block.
        ApkVerifier.Result v2VerifyResult =
                new ApkVerifier.Builder(v2AndV32Apk)
                        .setMinCheckedPlatformVersion(AndroidSdkVersion.N)
                        .build()
                        .verify();
        assertVerified(v2VerifyResult);
        assertTrue(v2VerifyResult.isVerifiedUsingV2Scheme());
        assertFalse(v2VerifyResult.isVerifiedUsingV3Scheme());
        assertTrue(v2VerifyResult.isVerifiedUsingV32Scheme());

        File placeholderIdsigFile = mTemporaryFolder.newFile();
        try (RandomAccessFile apkRaf = new RandomAccessFile(v2AndV32Apk, "r")) {
            DataSource apkDs = DataSources.asDataSource(apkRaf);
            V4SchemeSigner.ExtensionEntryConfig v32ExtEntry =
                    new V4SchemeSigner.ExtensionEntryConfig(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                            Integer.MAX_VALUE,
                            Arrays.asList(
                                    buildApkSigningBlockSignerConfig(
                                            FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                                    buildApkSigningBlockSignerConfig(
                                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME)));
            V4SchemeSigner.SignerConfig signerConfig =
                    new V4SchemeSigner.SignerConfig(
                            Collections.emptyList(),
                            Collections.emptyList(),
                            Collections.singletonList(v32ExtEntry));
            V4SchemeSigner.generateV4Signature(
                    RunnablesExecutor.SINGLE_THREADED,
                    apkDs,
                    signerConfig,
                    placeholderIdsigFile,
                    null);
        }

        ApkVerifier.Result placeholderResult =
                verifyWithV4SignatureFile(
                        v2AndV32Apk,
                        placeholderIdsigFile,
                        V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT);
        assertVerified(placeholderResult);
        assertFalse(placeholderResult.isVerifiedUsingV2Scheme());
        assertFalse(placeholderResult.isVerifiedUsingV3Scheme());
        assertTrue(placeholderResult.isVerifiedUsingV32Scheme());
        assertTrue(placeholderResult.isV4DefaultSignerPlaceholder());

        byte[] bogusDigest = sha256("bogus-apk-digest".getBytes(StandardCharsets.UTF_8));
        File foreignDefaultIdsigFile =
                replaceDefaultV4Signer(
                        placeholderIdsigFile,
                        v2AndV32Apk.length(),
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        bogusDigest);

        ApkVerifier.Result realDefaultResult =
                verifyWithV4SignatureFile(
                        v2AndV32Apk,
                        foreignDefaultIdsigFile,
                        V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT);
        assertFalse(realDefaultResult.isVerifiedUsingV2Scheme());
        assertFalse(realDefaultResult.isVerifiedUsingV3Scheme());
        assertTrue(realDefaultResult.isVerifiedUsingV32Scheme());
        assertFalse(realDefaultResult.isV4DefaultSignerPlaceholder());
        assertVerificationFailure(realDefaultResult, Issue.V4_SIG_V2_V3_SIGNERS_MISMATCH);
    }

    @Test
    public void verifyV42_v3OriginalV31RotatedV32Hybrid_verifies() throws Exception {
        File idsigFile =
                generateV42IdsigFile(
                        "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                        Integer.MAX_VALUE);

        ApkVerifier.Result result =
                verifyWithV4SignatureFile(
                        "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk", idsigFile, null);

        assertVerified(result);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertTrue(result.isVerifiedUsingV32Scheme());
        assertTrue(result.isVerifiedUsingV4Scheme());
        assertTrue(result.isVerifiedUsingV42ExtensionRegion());
        assertFalse(result.isV4DefaultSignerPlaceholder());
        assertEquals(2, result.getV4SchemeSigners().size());
        assertEquals(1, result.getV42Entries().size());
    }

    @Test
    public void verifyV42_unusedDefaultSlotCoveredByV31AndV32_verifiesWithPlaceholder()
            throws Exception {
        // When minSdkVersion is 33+, the V3.1 rotated signer covers SDK 33..36 and the V3.2 hybrid
        // signer covers SDK 37+, so the V3.0 default slot is never used on any supported SDK. A
        // placeholder default V4 signer should therefore be accepted.
        File baseIdsigFile =
                generateV42IdsigFile(
                        "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                        Integer.MAX_VALUE);
        File idsigFile = mTemporaryFolder.newFile();
        try (RandomAccessFile raf = new RandomAccessFile(baseIdsigFile, "r");
                FileOutputStream out = new FileOutputStream(idsigFile)) {
            DataSource ds = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(ds);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.SigningInfos origInfos =
                    V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
            V4Signature.SigningInfos placeholderDefaultWithV41 =
                    new V4Signature.SigningInfos(
                            V4Signature.SigningInfo.placeholder(), origInfos.signingInfoBlocks);
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(ds, headerPair.getSecond());
            V4SchemeSigner.writeTreeElided(
                    new V4Signature(
                            v4Sig.version,
                            v4Sig.hashingInfo,
                            placeholderDefaultWithV41.toByteArray()),
                    V4ExtensionRegion.serialize(toEntryV1List(extResult.entries)),
                    out);
        }

        ApkVerifier.Result result =
                verifyWithV4SignatureFile(
                        "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk", idsigFile, 33);

        assertVerified(result);
        assertTrue(result.isVerifiedUsingV4Scheme());
        assertTrue(result.isVerifiedUsingV42ExtensionRegion());
        assertTrue(result.isV4DefaultSignerPlaceholder());
    }

    @Test
    public void verifyV42_missingExtensionEntryForV32_reportsError() throws Exception {
        // An APK with a V3.2 hybrid block verified alongside a legacy-only V4 signature (no V4.2
        // extension entry for 0x70e1c89f) must fail with V42_SIG_MISSING_ENTRY_FOR_SIGNER.
        File idsigFile =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        null,
                        null,
                        0,
                        0);

        ApkVerifier.Result result =
                verifyWithV4SignatureFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", idsigFile, null);

        assertVerificationFailure(result, Issue.V42_SIG_MISSING_ENTRY_FOR_SIGNER);
    }

    @Test
    public void verifyV42_sdkGapInExtensionEntryForV32_reportsError() throws Exception {
        // The V3.2 block in v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk covers SDK 37..MAX_VALUE,
        // but this V4.2 entry only covers SDK 38..MAX_VALUE, leaving SDK 37 uncovered.
        File idsigFile =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        38,
                        Integer.MAX_VALUE);

        ApkVerifier.Result result =
                verifyWithV4SignatureFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", idsigFile, null);

        assertVerificationFailure(result, Issue.V42_SIG_MISSING_ENTRY_FOR_SIGNER);
    }

    @Test
    public void verifyV42_overlappingExtensionEntries_reportsError() throws Exception {
        byte[] apkBytes =
                Resources.toByteArray(getClass(), "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");
        DataSource apkDs = DataSources.asDataSource(ByteBuffer.wrap(apkBytes));
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        38);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4ExtensionRegion.EntryV1 entry1 = (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
            V4ExtensionRegion.EntryV1 entry2 =
                    signV42Entry(
                            apkDs.size(),
                            V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo),
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            38,
                            Integer.MAX_VALUE,
                            entry1.signingInfos.get(0).apkDigest,
                            entry1.signingInfos.get(1).apkDigest,
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            byte[] r1 = V4ExtensionRegion.serialize(Collections.singletonList(entry1));
            byte[] r2 = V4ExtensionRegion.serialize(Collections.singletonList(entry2));
            int e1Len = r1.length - V4ExtensionRegion.EXTENSION_TRAILER_SIZE;
            int e2Len = r2.length - V4ExtensionRegion.EXTENSION_TRAILER_SIZE;
            ByteBuffer overlappingBuf =
                    ByteBuffer.allocate(
                                    e1Len + e2Len + V4ExtensionRegion.EXTENSION_TRAILER_SIZE)
                            .order(java.nio.ByteOrder.LITTLE_ENDIAN);
            overlappingBuf.put(r1, 0, e1Len);
            overlappingBuf.put(r2, 0, e2Len);
            overlappingBuf.putInt(e1Len + e2Len);
            overlappingBuf.putLong(V4ExtensionRegion.EXTENSION_REGION_MAGIC);
            byte[] overlappingRegion = overlappingBuf.array();
            File overlappingIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(overlappingIdsig)) {
                V4SchemeSigner.writeTreeElided(v4Sig, overlappingRegion, out);
            }
            ApkVerifier.Result result =
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", overlappingIdsig, null);
            assertVerificationFailure(result, Issue.V42_SIG_OVERLAPPING_ENTRIES);
        }
    }

    @Test
    public void verifyV42_wrongSignerCountInV32Entry_reportsError() throws Exception {
        byte[] apkBytes =
                Resources.toByteArray(getClass(), "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");
        DataSource apkDs = DataSources.asDataSource(ByteBuffer.wrap(apkBytes));
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.HashingInfo hashingInfo =
                    V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            byte[] classicalDigest =
                    ((V4ExtensionRegion.EntryV1) extResult.entries.get(0))
                            .signingInfos.get(0)
                            .apkDigest;
            byte[] prefix =
                    V4ExtensionRegion.buildV1PrefixBytes(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            0,
                            1);
            V4Signature.SigningInfo singleRecord =
                    signSingleV42Record(
                            apkDs.size(),
                            hashingInfo,
                            classicalDigest,
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            prefix);
            V4ExtensionRegion.EntryV1 oneSignerEntry =
                    new V4ExtensionRegion.EntryV1(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            0,
                            Collections.singletonList(singleRecord));
            byte[] regionBytes =
                    V4ExtensionRegion.serialize(Collections.singletonList(oneSignerEntry));
            File badIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                V4SchemeSigner.writeTreeElided(v4Sig, regionBytes, out);
            }
            ApkVerifier.Result result =
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", badIdsig, null);
            assertVerificationFailure(result, Issue.V42_SIG_WRONG_SIGNER_COUNT);
        }
    }

    @Test
    public void verifyV42_placeholderDefaultSignerWhenClassicalSlotUsed_reportsError()
            throws Exception {
        // v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk has minSdkVersion < 37, so SDKs 24..36 use
        // the V3.0 classical signer; using a placeholder default V4 signer must fail.
        File idsigFile =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        null,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                        Integer.MAX_VALUE);

        ApkVerifier.Result result =
                verifyWithV4SignatureFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", idsigFile, null);

        assertVerificationFailure(result, Issue.V42_SIG_PLACEHOLDER_DEFAULT_SIGNER_USED);
    }

    @Test
    public void verifyV42_mismatchedClassicalCertificateInEntry_reportsError() throws Exception {
        byte[] apkBytes =
                Resources.toByteArray(getClass(), "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");
        DataSource apkDs = DataSources.asDataSource(ByteBuffer.wrap(apkBytes));
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4ExtensionRegion.EntryV1 validEntry =
                    (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
            // Sign the classical record with THIRD_RSA_2048 instead of SECOND_RSA_2048.
            V4ExtensionRegion.EntryV1 mismatchedCertEntry =
                    signV42Entry(
                            apkDs.size(),
                            V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo),
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            validEntry.signingInfos.get(0).apkDigest,
                            validEntry.signingInfos.get(1).apkDigest,
                            THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            byte[] regionBytes =
                    V4ExtensionRegion.serialize(Collections.singletonList(mismatchedCertEntry));
            File badIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                V4SchemeSigner.writeTreeElided(v4Sig, regionBytes, out);
            }
            ApkVerifier.Result result =
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", badIdsig, null);
            assertVerificationFailure(result, Issue.V4_SIG_V2_V3_SIGNERS_MISMATCH);
        }
    }

    @Test
    public void verifyV42_mismatchedPerSignerDigestInEntry_reportsError() throws Exception {
        byte[] apkBytes =
                Resources.toByteArray(getClass(), "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");
        DataSource apkDs = DataSources.asDataSource(ByteBuffer.wrap(apkBytes));
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4ExtensionRegion.EntryV1 validEntry =
                    (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
            // Put the PQC signer's 64-byte digest into the classical signer's record.
            V4ExtensionRegion.EntryV1 mismatchedDigestEntry =
                    signV42Entry(
                            apkDs.size(),
                            V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo),
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            validEntry.signingInfos.get(1).apkDigest,
                            validEntry.signingInfos.get(1).apkDigest,
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            byte[] regionBytes =
                    V4ExtensionRegion.serialize(Collections.singletonList(mismatchedDigestEntry));
            File badIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                V4SchemeSigner.writeTreeElided(v4Sig, regionBytes, out);
            }
            ApkVerifier.Result result =
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", badIdsig, null);
            assertVerificationFailure(result, Issue.V4_SIG_V2_V3_DIGESTS_MISMATCH);
        }
    }

    @Test
    public void verifyV42_mismatchedPqcCertificateInEntry_reportsError() throws Exception {
        byte[] apkBytes =
                Resources.toByteArray(getClass(), "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");
        DataSource apkDs = DataSources.asDataSource(ByteBuffer.wrap(apkBytes));
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4ExtensionRegion.EntryV1 validEntry =
                    (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
            // Sign the PQC record with ML-DSA-87 instead of ML-DSA-65.
            V4ExtensionRegion.EntryV1 mismatchedPqcEntry =
                    signV42Entry(
                            apkDs.size(),
                            V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo),
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            validEntry.signingInfos.get(0).apkDigest,
                            validEntry.signingInfos.get(1).apkDigest,
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            Resources.ML_DSA_87_CONSCRYPT_SIGNER_RESOURCE_NAME);
            byte[] regionBytes =
                    V4ExtensionRegion.serialize(Collections.singletonList(mismatchedPqcEntry));
            File badIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                V4SchemeSigner.writeTreeElided(v4Sig, regionBytes, out);
            }
            ApkVerifier.Result result =
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", badIdsig, null);
            assertVerificationFailure(result, Issue.V4_SIG_V2_V3_SIGNERS_MISMATCH);
        }
    }

    @Test
    public void verifyV42_bothEntrySignersClassical_reportsError() throws Exception {
        byte[] apkBytes =
                Resources.toByteArray(getClass(), "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");
        DataSource apkDs = DataSources.asDataSource(ByteBuffer.wrap(apkBytes));
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4ExtensionRegion.EntryV1 validEntry =
                    (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
            V4ExtensionRegion.EntryV1 twoClassicalEntry =
                    signV42Entry(
                            apkDs.size(),
                            V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo),
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            validEntry.signingInfos.get(0).apkDigest,
                            validEntry.signingInfos.get(0).apkDigest,
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
            byte[] regionBytes =
                    V4ExtensionRegion.serialize(Collections.singletonList(twoClassicalEntry));
            File badIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                V4SchemeSigner.writeTreeElided(v4Sig, regionBytes, out);
            }
            ApkVerifier.Result result =
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", badIdsig, null);
            assertVerificationFailure(result, Issue.V42_SIG_HYBRID_SIGNER_ROLES_MISMATCH);
        }
    }

    @Test
    public void verifyV42_wrongSignerCountInV31Entry_reportsError() throws Exception {
        byte[] apkBytes =
                Resources.toByteArray(
                        getClass(), "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk");
        DataSource apkDs = DataSources.asDataSource(ByteBuffer.wrap(apkBytes));
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4ExtensionRegion.EntryV1 v32Entry =
                    (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
            V4ExtensionRegion.EntryV1 twoSignerV31Entry =
                    signV42Entry(
                            apkDs.size(),
                            V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo),
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                            33,
                            36,
                            v32Entry.signingInfos.get(0).apkDigest,
                            v32Entry.signingInfos.get(0).apkDigest,
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
            byte[] regionBytes =
                    V4ExtensionRegion.serialize(Arrays.asList(twoSignerV31Entry, v32Entry));
            File badIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                V4SchemeSigner.writeTreeElided(v4Sig, regionBytes, out);
            }
            ApkVerifier.Result result =
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk", badIdsig, null);
            assertVerificationFailure(result, Issue.V42_SIG_WRONG_SIGNER_COUNT);
        }
    }

    @Test
    public void verifyV4_corruptedLegacyDefaultSignature_reportsError() throws Exception {
        File validIdsig =
                generateV42IdsigFile(
                        "original.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        null,
                        null,
                        0,
                        0);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.SigningInfos origInfos =
                    V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
            V4Signature.SigningInfo orig = origInfos.signingInfo;
            byte[] badSig = orig.signature.clone();
            badSig[0] ^= (byte) 0xFF;
            V4Signature.SigningInfo corruptedInfo =
                    new V4Signature.SigningInfo(
                            orig.apkDigest,
                            orig.certificate,
                            orig.additionalData,
                            orig.publicKey,
                            orig.signatureAlgorithmId,
                            badSig);
            V4Signature corruptedV4 =
                    new V4Signature(
                            v4Sig.version,
                            v4Sig.hashingInfo,
                            new V4Signature.SigningInfos(corruptedInfo).toByteArray());
            File badIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                V4SchemeSigner.writeTreeElided(corruptedV4, out);
            }
            ApkVerifier.Result result = verifyWithV4SignatureFile("original.apk", badIdsig, null);
            assertVerificationFailure(result, Issue.V4_SIG_DID_NOT_VERIFY);
        }
    }

    @Test
    public void verifyV42_bothEntrySignersPqc_reportsError() throws Exception {
        byte[] apkBytes =
                Resources.toByteArray(getClass(), "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");
        DataSource apkDs = DataSources.asDataSource(ByteBuffer.wrap(apkBytes));
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4ExtensionRegion.EntryV1 validEntry =
                    (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
            V4ExtensionRegion.EntryV1 twoPqcEntry =
                    signV42Entry(
                            apkDs.size(),
                            V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo),
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            validEntry.signingInfos.get(1).apkDigest,
                            validEntry.signingInfos.get(1).apkDigest,
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                            Resources.ML_DSA_87_CONSCRYPT_SIGNER_RESOURCE_NAME);
            byte[] regionBytes =
                    V4ExtensionRegion.serialize(Collections.singletonList(twoPqcEntry));
            File badIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                V4SchemeSigner.writeTreeElided(v4Sig, regionBytes, out);
            }
            ApkVerifier.Result result =
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", badIdsig, null);
            assertVerificationFailure(result, Issue.V42_SIG_HYBRID_SIGNER_ROLES_MISMATCH);
        }
    }

    @Test
    public void verifyV42_emptyOrTruncatedApkDigestInEntry_reportsError() throws Exception {
        byte[] apkBytes =
                Resources.toByteArray(getClass(), "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");
        DataSource apkDs = DataSources.asDataSource(ByteBuffer.wrap(apkBytes));
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.HashingInfo hashingInfo =
                    V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4ExtensionRegion.EntryV1 validEntry =
                    (V4ExtensionRegion.EntryV1) extResult.entries.get(0);

            // 1. Empty apkDigest on classical record
            V4ExtensionRegion.EntryV1 emptyDigestEntry =
                    signV42Entry(
                            apkDs.size(),
                            hashingInfo,
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            new byte[0],
                            validEntry.signingInfos.get(1).apkDigest,
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            File emptyDigestIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(emptyDigestIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(Collections.singletonList(emptyDigestEntry)),
                        out);
            }
            assertVerificationFailure(
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", emptyDigestIdsig, null),
                    Issue.V4_SIG_V2_V3_DIGESTS_MISMATCH);

            // 2. Truncated (16-byte) apkDigest on classical record
            byte[] truncatedDigest =
                    Arrays.copyOf(validEntry.signingInfos.get(0).apkDigest, 16);
            V4ExtensionRegion.EntryV1 truncatedDigestEntry =
                    signV42Entry(
                            apkDs.size(),
                            hashingInfo,
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            truncatedDigest,
                            validEntry.signingInfos.get(1).apkDigest,
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            File truncatedDigestIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(truncatedDigestIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(
                                Collections.singletonList(truncatedDigestEntry)),
                        out);
            }
            assertVerificationFailure(
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                            truncatedDigestIdsig,
                            null),
                    Issue.V4_SIG_V2_V3_DIGESTS_MISMATCH);
        }
    }

    @Test
    public void verifyV42_v41BlockWithOnlyV30Signer_reportsError() throws Exception {
        // v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk has V3.0 and V3.2 blocks, but NO V3.1 block.
        // Including a V4.1 SigningInfoBlock (0x1b93ad61) in the legacy header must fail with
        // V4_SIG_MULTIPLE_SIGNERS.
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4Signature.SigningInfos origInfos =
                    V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
            V4Signature.SigningInfoBlock extraV41Block =
                    new V4Signature.SigningInfoBlock(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                            origInfos.signingInfo.toByteArray());
            V4Signature v4WithUnexpectedV41 =
                    new V4Signature(
                            v4Sig.version,
                            v4Sig.hashingInfo,
                            new V4Signature.SigningInfos(
                                            origInfos.signingInfo, extraV41Block)
                                    .toByteArray());
            File badIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4WithUnexpectedV41,
                        V4ExtensionRegion.serialize(toEntryV1List(extResult.entries)),
                        out);
            }
            ApkVerifier.Result result =
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", badIdsig, null);
            assertVerificationFailure(result, Issue.V4_SIG_MULTIPLE_SIGNERS);
        }
    }

    @Test
    public void verifyV42_reversedSignerOrderInV32Entry_verifies() throws Exception {
        // A V3.2 extension entry whose 2 records are ordered [pqc, classical] (reversed relative
        // to the standard [classical, pqc] order) must still verify when roles and digests match.
        byte[] apkBytes =
                Resources.toByteArray(getClass(), "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");
        DataSource apkDs = DataSources.asDataSource(ByteBuffer.wrap(apkBytes));
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.HashingInfo hashingInfo =
                    V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4ExtensionRegion.EntryV1 validEntry =
                    (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
            byte[] prefix =
                    V4ExtensionRegion.buildV1PrefixBytes(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            0,
                            2);
            V4Signature.SigningInfo pqcRecord =
                    signSingleV42Record(
                            apkDs.size(),
                            hashingInfo,
                            validEntry.signingInfos.get(1).apkDigest,
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                            prefix);
            V4Signature.SigningInfo classicalRecord =
                    signSingleV42Record(
                            apkDs.size(),
                            hashingInfo,
                            validEntry.signingInfos.get(0).apkDigest,
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            prefix);
            V4ExtensionRegion.EntryV1 reversedEntry =
                    new V4ExtensionRegion.EntryV1(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            0,
                            Arrays.asList(pqcRecord, classicalRecord));
            File reversedIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(reversedIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(Collections.singletonList(reversedEntry)),
                        out);
            }
            ApkVerifier.Result result =
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", reversedIdsig, null);
            assertVerified(result);
            assertTrue(result.isVerifiedUsingV4Scheme());
            assertTrue(result.isVerifiedUsingV42ExtensionRegion());
            assertEquals(1, result.getV42Entries().size());
            assertEquals(2, result.getV42Entries().get(0).getSigners().size());
        }
    }

    @Test
    public void verifyV42_unusedDefaultSlotWithRealSigner_verifies() throws Exception {
        // When minSdkVersionOverride = 33, V3.1 covers 33..36 and V3.2 covers 37..MAX_VALUE so the
        // V3.0 default slot is unused on checked SDKs, but providing a valid real (non-placeholder)
        // default V4 signer must still verify cleanly.
        File idsigFile =
                generateV42IdsigFile(
                        "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                        Integer.MAX_VALUE);

        ApkVerifier.Result result =
                verifyWithV4SignatureFile(
                        "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk", idsigFile, 33);

        assertVerified(result);
        assertTrue(result.isVerifiedUsingV4Scheme());
        assertTrue(result.isVerifiedUsingV42ExtensionRegion());
        assertFalse(result.isV4DefaultSignerPlaceholder());
    }

    @Test
    public void verifyV42_v31ExtensionEntryCoveringSdk38Plus_verifies() throws Exception {
        // Sign an APK with V3.0 (FIRST_RSA_2048) + 2 V3.1 signers: R1 (SECOND_RSA_2048, 35..38) and
        // R2 (THIRD_RSA_2048, 39..MAX_VALUE). Put R1 in the legacy V4.1 SigningInfoBlock and R2 in
        // a 0x1b93ad61 V4.2 extension entry covering [39, MAX_VALUE].
        File apkFile = signMultiV31Apk(35, 39);
        File idsigFile = buildMultiV31IdsigFile(
                apkFile,
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                39,
                Integer.MAX_VALUE);

        ApkVerifier.Result result = verifyWithV4SignatureFile(apkFile, idsigFile, null);
        assertVerified(result);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertTrue(result.isVerifiedUsingV4Scheme());
        assertTrue(result.isVerifiedUsingV42ExtensionRegion());
        assertFalse(result.isV4DefaultSignerPlaceholder());
        assertEquals(1, result.getV42Entries().size());
        assertEquals(
                V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                result.getV42Entries().get(0).getBlockId());
        assertEquals(2, result.getV4SchemeSigners().size());
        assertEquals(1, result.getV42Entries().get(0).getSigners().size());
    }

    @Test
    public void verifyV42_secondV31SignerTargetingSdk37InExtensionEntry_reportsMissingEntryError()
            throws Exception {
        // Sign an APK with V3.0 (FIRST_RSA_2048) + 2 V3.1 signers: R1 (SECOND_RSA_2048, 34..35) and
        // R2 (THIRD_RSA_2048, 36..MAX_VALUE). Even if a 0x1b93ad61 extension entry has
        // minSdkVersion=36, 0x1b93ad61 extension entries only provide V4 coverage for SDK >= 38, so
        // SDKs 36..37 of R2 remain uncovered and verification fails with
        // V42_SIG_MISSING_ENTRY_FOR_SIGNER.
        File apkFile = signMultiV31Apk(34, 36);
        File idsigFile = buildMultiV31IdsigFile(
                apkFile,
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                36,
                Integer.MAX_VALUE);

        ApkVerifier.Result result = verifyWithV4SignatureFile(apkFile, idsigFile, null);
        assertVerificationFailure(result, Issue.V42_SIG_MISSING_ENTRY_FOR_SIGNER);
    }

    @Test
    public void verifyV42_wideV31ExtensionEntrySpanningTwoV31Signers_reportsSignersMismatch()
            throws Exception {
        // Sign an APK with V3.0 (FIRST_RSA_2048) + 2 V3.1 signers: R1 (SECOND_RSA_2048, 39..40) and
        // R2 (THIRD_RSA_2048, 41..MAX_VALUE). A single wide 0x1b93ad61 entry [39, MAX_VALUE] signed
        // by SECOND_RSA_2048 overlaps both R1 and R2 and fails certificate cross-checking against
        // R2 with V4_SIG_V2_V3_SIGNERS_MISMATCH.
        File apkFile = signMultiV31Apk(39, 41);
        File idsigFile = buildMultiV31IdsigFile(
                apkFile,
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                null,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                39,
                Integer.MAX_VALUE);

        ApkVerifier.Result result = verifyWithV4SignatureFile(apkFile, idsigFile, null);
        assertVerificationFailure(result, Issue.V4_SIG_V2_V3_SIGNERS_MISMATCH);
    }

    @Test
    public void verifyV42_unmatchedV31ExtensionEntry_emitsWarningAndDoesNotSetV42Verified()
            throws Exception {
        // An APK with only V3.0 (original.apk) whose .idsig file contains a valid default V4
        // signature plus an unmatched 0x1b93ad61 extension entry [39, MAX_VALUE] must emit
        // V42_SIG_UNMATCHED_ENTRY as a warning and keep isVerifiedUsingV42ExtensionRegion() false.
        byte[] apkBytes = Resources.toByteArray(getClass(), "original.apk");
        File apkFile = mTemporaryFolder.newFile();
        Files.write(apkFile.toPath(), apkBytes);
        File idsigFile = buildMultiV31IdsigFile(
                apkFile,
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                null,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                39,
                Integer.MAX_VALUE);

        ApkVerifier.Result result = verifyWithV4SignatureFile(apkFile, idsigFile, null);
        assertVerified(result);
        assertTrue(result.isVerifiedUsingV4Scheme());
        assertFalse(result.isVerifiedUsingV42ExtensionRegion());
        assertVerificationWarning(result, Issue.V42_SIG_UNMATCHED_ENTRY);
    }

    @Test
    public void verifyV42_sdk37WarningGatingSupersededV31AndDevReleaseTargeting() throws Exception {
        enableMlDsaForTest();
        // 1. When minSdkVersionOverride = 38, V42_SIG_HYBRID_TARGETS_SDK_37 is not emitted because
        //    SDK 37 is outside the checked range.
        File idsig37 =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        ApkVerifier.Result resultMin38 =
                verifyWithV4SignatureFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", idsig37, 38);
        assertVerified(resultMin38);
        for (IssueWithParams warning : resultMin38.getWarnings()) {
            assertFalse(warning.getIssue() == Issue.V42_SIG_HYBRID_TARGETS_SDK_37);
        }

        // 2. When minSdkVersionOverride = 37 on an APK where V3.1 covers 33..36 (or 35..MAX_VALUE)
        //    and V3.2 covers 37..MAX_VALUE, V3.1 is completely superseded by V3.2 on the checked
        //    SDK range [37, MAX_VALUE], so a V4 signature with no V4.1 SigningInfoBlock and only
        //    the V3.2 extension entry verifies without a false missing-entry failure.
        File idsigSupersededV31 =
                generateV42IdsigFile(
                        "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk",
                        null,
                        null,
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        ApkVerifier.Result resultSuperseded =
                verifyWithV4SignatureFile(
                        "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk",
                        idsigSupersededV31,
                        37);
        assertVerified(resultSuperseded);
        assertTrue(resultSuperseded.isVerifiedUsingV42ExtensionRegion());
        assertTrue(resultSuperseded.isV4DefaultSignerPlaceholder());

        // Also exercise v32CoveredIntervals when the V3.1 signer's own [minSdk, maxSdk] is
        // [35, MAX_VALUE] (so v31MinSdk = 37 <= v31MaxSdk = MAX_VALUE on [37, MAX_VALUE]) and V3.2
        // covers [37, MAX_VALUE].
        ApkSigner.SignerConfig origSigner =
                Resources.getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage12 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig v31Overlapping =
                Resources.getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, 35, lineage12);
        SigningCertificateLineage lineage123 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig v32Classical37 =
                Resources.getDefaultSignerConfigFromResources(
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, 37, lineage123);
        SigningCertificateLineage.SignerConfig secondLineageConfig =
                Resources.toLineageSignerConfig(
                        ApkSignerTest.class, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig mldsaTemp =
                Resources.getDefaultSignerConfigFromResources(
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME, false, 37, null);
        SigningCertificateLineage.SignerConfig mldsaLineageConfig =
                new SigningCertificateLineage.SignerConfig.Builder(
                                mldsaTemp.getKeyConfig(), mldsaTemp.getCertificates().get(0))
                        .build();
        SigningCertificateLineage pqcLineage12Mldsa =
                lineage12.spawnDescendant(secondLineageConfig, mldsaLineageConfig);
        ApkSigner.SignerConfig v32Pqc37 =
                Resources.getDefaultSignerConfigFromResources(
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME, false, 37, pqcLineage12Mldsa);
        ApkSigner.HybridSignerConfig hybrid37 =
                new ApkSigner.HybridSignerConfig.Builder()
                        .setClassicalSignerConfig(v32Classical37)
                        .setPqcSignerConfig(v32Pqc37)
                        .setMinSdkVersion(37)
                        .build();
        File overlappingV31Apk = mTemporaryFolder.newFile();
        new ApkSigner.Builder(Arrays.asList(origSigner, v31Overlapping))
                .setInputApk(
                        DataSources.asDataSource(
                                ByteBuffer.wrap(
                                        Resources.toByteArray(getClass(), "original.apk"))))
                .setOutputApk(overlappingV31Apk)
                .setV1SigningEnabled(false)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(false)
                .setHybridSignerConfig(hybrid37)
                .build()
                .sign();
        File overlappingV31Idsig = mTemporaryFolder.newFile();
        try (RandomAccessFile apkRaf = new RandomAccessFile(overlappingV31Apk, "r")) {
            DataSource apkDs = DataSources.asDataSource(apkRaf);
            V4SchemeSigner.ExtensionEntryConfig hybridEntry =
                    new V4SchemeSigner.ExtensionEntryConfig(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            Arrays.asList(
                                    buildApkSigningBlockSignerConfig(
                                            THIRD_RSA_2048_SIGNER_RESOURCE_NAME),
                                    buildApkSigningBlockSignerConfig(
                                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME)));
            V4SchemeSigner.generateV4Signature(
                    RunnablesExecutor.SINGLE_THREADED,
                    apkDs,
                    new V4SchemeSigner.SignerConfig(
                            Collections.emptyList(),
                            Collections.emptyList(),
                            Collections.singletonList(hybridEntry)),
                    overlappingV31Idsig,
                    null);
        }
        ApkVerifier.Result overlappingSupersededResult =
                verifyWithV4SignatureFile(overlappingV31Apk, overlappingV31Idsig, 37);
        assertVerified(overlappingSupersededResult);
        assertTrue(overlappingSupersededResult.isVerifiedUsingV42ExtensionRegion());
        assertTrue(overlappingSupersededResult.isV4DefaultSignerPlaceholder());

        // 3. When a V3.2 hybrid signer targets V3SchemeConstants.DEV_RELEASE (38), its encoded
        //    minSdkVersion is 37 with SIGNER_TARGETS_DEV_RELEASE_ATTR_ID set. It must NOT emit
        //    V42_SIG_HYBRID_TARGETS_SDK_37, and because V3.0 covers released SDK 37, a placeholder
        //    default V4 signer must be rejected when verifying for minSdkVersionOverride = 37.
        ApkSigner.SignerConfig originalSigner =
                Resources.getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage classicalLineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig hybridClassical =
                Resources.getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        V3SchemeConstants.DEV_RELEASE,
                        classicalLineage);
        SigningCertificateLineage pqcLineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_ML_DSA_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig hybridPqc =
                Resources.getDefaultSignerConfigFromResources(
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        false,
                        V3SchemeConstants.DEV_RELEASE,
                        pqcLineage);
        ApkSigner.HybridSignerConfig hybridDevRelease =
                new ApkSigner.HybridSignerConfig.Builder()
                        .setClassicalSignerConfig(hybridClassical)
                        .setPqcSignerConfig(hybridPqc)
                        .setMinSdkVersion(V3SchemeConstants.DEV_RELEASE)
                        .build();
        File devReleaseApk = mTemporaryFolder.newFile();
        File devReleaseIdsig = new File(devReleaseApk.getCanonicalPath() + ".idsig");
        new ApkSigner.Builder(Collections.singletonList(originalSigner))
                .setInputApk(
                        DataSources.asDataSource(
                                ByteBuffer.wrap(
                                        Resources.toByteArray(getClass(), "original.apk"))))
                .setOutputApk(devReleaseApk)
                .setV4SignatureOutputFile(devReleaseIdsig)
                .setV4ErrorReportingEnabled(true)
                .setV1SigningEnabled(false)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(true)
                .setHybridSignerConfig(hybridDevRelease)
                .build()
                .sign();
        ApkVerifier.Result devResult =
                verifyWithV4SignatureFile(devReleaseApk, devReleaseIdsig, 37);
        assertVerified(devResult);
        assertTrue(devResult.getV32SchemeSigner().getPqcSignerInfo().getSignerTargetsDevRelease());
        assertEquals(1, devResult.getV42Entries().size());
        assertEquals(
                V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE,
                devResult.getV42Entries().get(0).getFlags());
        assertTrue(devResult.getV42Entries().get(0).targetsDevRelease());
        for (IssueWithParams warning : devResult.getWarnings()) {
            assertFalse(warning.getIssue() == Issue.V42_SIG_HYBRID_TARGETS_SDK_37);
        }

        // Replacing the default V4 signer with a placeholder on devReleaseApk when checking SDK 37
        // must fail with V42_SIG_PLACEHOLDER_DEFAULT_SIGNER_USED because V3.0 covers released 37.
        try (RandomAccessFile raf = new RandomAccessFile(devReleaseIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4Signature.SigningInfo placeholderDefault = V4Signature.SigningInfo.placeholder();
            V4Signature placeholderV4 =
                    new V4Signature(
                            v4Sig.version,
                            v4Sig.hashingInfo,
                            new V4Signature.SigningInfos(placeholderDefault).toByteArray());
            File placeholderDevIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(placeholderDevIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        placeholderV4,
                        V4ExtensionRegion.serialize(toEntryV1List(extResult.entries)),
                        out);
            }
            ApkVerifier.Result placeholderDevResult =
                    verifyWithV4SignatureFile(devReleaseApk, placeholderDevIdsig, 37);
            assertVerificationFailure(
                    placeholderDevResult, Issue.V42_SIG_PLACEHOLDER_DEFAULT_SIGNER_USED);
        }
    }

    @Test
    public void verifyV42_classicalSignerWithUnsupportedOnlyExtensionRegion_verifiesWithWarning()
            throws Exception {
        File baseIdsig =
                generateV42IdsigFile(
                        "original.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        null,
                        null,
                        0,
                        0);
        try (RandomAccessFile raf = new RandomAccessFile(baseIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            byte[] unsupportedRegion =
                    wrapRawV42Region(
                            buildRawV42Entry(
                                    2,
                                    V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                                    37,
                                    Integer.MAX_VALUE,
                                    new byte[] {0x01, 0x02, 0x03, 0x04}));
            File idsigWithUnsupported = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(idsigWithUnsupported)) {
                V4SchemeSigner.writeTreeElided(v4Sig, unsupportedRegion, out);
            }

            ApkVerifier.Result result =
                    verifyWithV4SignatureFile("original.apk", idsigWithUnsupported, null);
            assertVerified(result);
            assertTrue(result.isVerifiedUsingV4Scheme());
            assertFalse(result.isVerifiedUsingV42ExtensionRegion());
            assertEquals(1, result.getV42Entries().size());
            assertEquals(2, result.getV42Entries().get(0).getEntryVersion());
            assertTrue(result.getV42Entries().get(0).getSigners().isEmpty());
            assertVerificationWarning(result, Issue.V42_SIG_UNSUPPORTED_ENTRY_VERSION);
        }
    }

    @Test
    public void verifyV42_hybridCoveredOnlyByUnsupportedEntry_reportsMissingEntryAndWarning()
            throws Exception {
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            byte[] validRegion = V4ExtensionRegion.serialize(toEntryV1List(extResult.entries));
            // Relabel the signed v1 entry's entry_version (bytes [4..7] inside the entry framing)
            // from 1 to 2 so it is skipped as an unsupported version and cannot cover V3.2.
            ByteBuffer relabeled =
                    ByteBuffer.wrap(validRegion.clone()).order(java.nio.ByteOrder.LITTLE_ENDIAN);
            relabeled.putInt(4, 2);
            File relabeledIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(relabeledIdsig)) {
                V4SchemeSigner.writeTreeElided(v4Sig, relabeled.array(), out);
            }

            ApkVerifier.Result result =
                    verifyWithV4SignatureFile(
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk", relabeledIdsig, null);
            assertVerificationFailure(result, Issue.V42_SIG_MISSING_ENTRY_FOR_SIGNER);
            assertVerificationWarning(result, Issue.V42_SIG_UNSUPPORTED_ENTRY_VERSION);
            assertFalse(result.isVerifiedUsingV42ExtensionRegion());
            assertEquals(1, result.getV42Entries().size());
            assertEquals(2, result.getV42Entries().get(0).getEntryVersion());
            assertTrue(result.getV42Entries().get(0).getSigners().isEmpty());
        }
    }

    @Test
    public void verifyV42_overlappingUnsupportedEntries_doNotReportOverlapError() throws Exception {
        File baseIdsig =
                generateV42IdsigFile(
                        "original.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        null,
                        null,
                        0,
                        0);
        try (RandomAccessFile raf = new RandomAccessFile(baseIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            byte[] entry1 =
                    buildRawV42Entry(
                            2,
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            39,
                            new byte[] {0x01});
            byte[] entry2 =
                    buildRawV42Entry(
                            2,
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            38,
                            40,
                            new byte[] {0x02});
            File idsigWithOverlap = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(idsigWithOverlap)) {
                V4SchemeSigner.writeTreeElided(v4Sig, wrapRawV42Region(entry1, entry2), out);
            }

            ApkVerifier.Result result =
                    verifyWithV4SignatureFile("original.apk", idsigWithOverlap, null);
            assertVerified(result);
            assertTrue(result.isVerifiedUsingV4Scheme());
            assertFalse(result.isVerifiedUsingV42ExtensionRegion());
            assertEquals(2, result.getV42Entries().size());
            int unsupportedWarnings = 0;
            for (IssueWithParams warning : result.getWarnings()) {
                if (warning.getIssue() == Issue.V42_SIG_UNSUPPORTED_ENTRY_VERSION) {
                    unsupportedWarnings++;
                }
            }
            assertEquals(2, unsupportedWarnings);
            for (IssueWithParams error : result.getErrors()) {
                assertFalse(error.getIssue() == Issue.V42_SIG_OVERLAPPING_ENTRIES);
            }
        }
    }

    @Test
    public void verifyV4_unusedDefaultSlotWithForeignKeyOnV30AndV31_reportsSignersMismatch()
            throws Exception {
        // Sign an APK with V3.0 (FIRST) + V3.1 [33, MAX] (SECOND) and V4 enabled.
        ApkSigner.SignerConfig originalSigner =
                Resources.getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage2 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig rotatedSigner =
                Resources.getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, 33, lineage2);
        File signedApk = mTemporaryFolder.newFile();
        File validIdsig = new File(signedApk.getCanonicalPath() + ".idsig");
        new ApkSigner.Builder(Arrays.asList(originalSigner, rotatedSigner))
                .setInputApk(
                        DataSources.asDataSource(
                                ByteBuffer.wrap(
                                        Resources.toByteArray(getClass(), "original.apk"))))
                .setOutputApk(signedApk)
                .setV4SignatureOutputFile(validIdsig)
                .setV4ErrorReportingEnabled(true)
                .setV1SigningEnabled(false)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(true)
                .build()
                .sign();

        // With the correct default V4 signer, verifying at minSdk=33 (default slot inactive)
        // must still succeed.
        ApkVerifier.Result validResult = verifyWithV4SignatureFile(signedApk, validIdsig, 33);
        assertVerified(validResult);
        assertTrue(validResult.isVerifiedUsingV4Scheme());

        // Replacing the real default V4 signer with a self-consistent foreign key must fail with
        // V4_SIG_V2_V3_SIGNERS_MISMATCH even when minSdk=33 leaves the default slot inactive.
        try (RandomAccessFile raf = new RandomAccessFile(validIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.HashingInfo hashingInfo =
                    V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
            V4Signature.SigningInfos origInfos =
                    V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
            V4Signature.SigningInfo foreignDefault =
                    signSingleV42Record(
                            signedApk.length(),
                            hashingInfo,
                            new byte[32],
                            THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                            null);
            V4Signature foreignDefaultV4 =
                    new V4Signature(
                            v4Sig.version,
                            v4Sig.hashingInfo,
                            new V4Signature.SigningInfos(
                                            foreignDefault, origInfos.signingInfoBlocks)
                                    .toByteArray());
            File badIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                V4SchemeSigner.writeTreeElided(foreignDefaultV4, out);
            }
            ApkVerifier.Result badResult = verifyWithV4SignatureFile(signedApk, badIdsig, 33);
            assertVerificationFailure(badResult, Issue.V4_SIG_V2_V3_SIGNERS_MISMATCH);
        }
    }

    @Test
    public void verifyV42_v30AndV2ExtensionEntries_crossCheckedAgainstApkSigners()
            throws Exception {
        // 1. V3.0 (0xf05368c0) extension entry on a V1+V2+V3.0 APK signed by FIRST_RSA_2048.
        byte[] origApkBytes = Resources.toByteArray(getClass(), "original.apk");
        ApkSigner.SignerConfig v30Signer =
                Resources.getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        File v30Apk = mTemporaryFolder.newFile();
        File baseIdsig = new File(v30Apk.getCanonicalPath() + ".idsig");
        new ApkSigner.Builder(Collections.singletonList(v30Signer))
                .setInputApk(DataSources.asDataSource(ByteBuffer.wrap(origApkBytes)))
                .setOutputApk(v30Apk)
                .setV4SignatureOutputFile(baseIdsig)
                .setV4ErrorReportingEnabled(true)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(true)
                .build()
                .sign();
        try (RandomAccessFile raf = new RandomAccessFile(baseIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.HashingInfo hashingInfo =
                    V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
            byte[] apkDigest =
                    V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos)
                            .signingInfo
                            .apkDigest;
            byte[] prefix =
                    V4ExtensionRegion.buildV1PrefixBytes(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID,
                            AndroidSdkVersion.P,
                            Integer.MAX_VALUE,
                            0,
                            1);

            V4ExtensionRegion.EntryV1 wrongKeyV30Entry =
                    new V4ExtensionRegion.EntryV1(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID,
                            AndroidSdkVersion.P,
                            Integer.MAX_VALUE,
                            0,
                            Collections.singletonList(
                                    signSingleV42Record(
                                            v30Apk.length(),
                                            hashingInfo,
                                            apkDigest,
                                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                                            prefix)));
            File wrongKeyIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(wrongKeyIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(Collections.singletonList(wrongKeyV30Entry)),
                        out);
            }
            ApkVerifier.Result wrongV30Result =
                    verifyWithV4SignatureFile(v30Apk, wrongKeyIdsig, null);
            assertVerificationFailure(wrongV30Result, Issue.V4_SIG_V2_V3_SIGNERS_MISMATCH);

            V4ExtensionRegion.EntryV1 validV30Entry =
                    new V4ExtensionRegion.EntryV1(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID,
                            AndroidSdkVersion.P,
                            Integer.MAX_VALUE,
                            0,
                            Collections.singletonList(
                                    signSingleV42Record(
                                            v30Apk.length(),
                                            hashingInfo,
                                            apkDigest,
                                            FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                                            prefix)));
            File validV30Idsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(validV30Idsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(Collections.singletonList(validV30Entry)),
                        out);
            }
            ApkVerifier.Result validV30Result =
                    verifyWithV4SignatureFile(v30Apk, validV30Idsig, null);
            assertVerified(validV30Result);
            assertTrue(validV30Result.isVerifiedUsingV3Scheme());
            assertTrue(validV30Result.isVerifiedUsingV42ExtensionRegion());
            for (IssueWithParams warning : validV30Result.getWarnings()) {
                assertFalse(warning.getIssue() == Issue.V42_SIG_UNMATCHED_ENTRY);
            }
        }

        // 2. V2 (0x7109871a) extension entry on a V2-only APK signed by FIRST_RSA_2048.
        ApkSigner.SignerConfig v2Signer =
                Resources.getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        File v2OnlyApk = mTemporaryFolder.newFile();
        File v2BaseIdsig = new File(v2OnlyApk.getCanonicalPath() + ".idsig");
        new ApkSigner.Builder(Collections.singletonList(v2Signer))
                .setInputApk(DataSources.asDataSource(ByteBuffer.wrap(origApkBytes)))
                .setOutputApk(v2OnlyApk)
                .setV4SignatureOutputFile(v2BaseIdsig)
                .setV4ErrorReportingEnabled(true)
                .setV1SigningEnabled(false)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(false)
                .setV4SigningEnabled(true)
                .build()
                .sign();
        try (RandomAccessFile raf = new RandomAccessFile(v2BaseIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.HashingInfo hashingInfo =
                    V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
            byte[] apkDigest =
                    V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos)
                            .signingInfo
                            .apkDigest;
            byte[] prefix =
                    V4ExtensionRegion.buildV1PrefixBytes(
                            V2SchemeConstants.APK_SIGNATURE_SCHEME_V2_BLOCK_ID,
                            AndroidSdkVersion.N,
                            Integer.MAX_VALUE,
                            0,
                            1);

            V4ExtensionRegion.EntryV1 wrongKeyV2Entry =
                    new V4ExtensionRegion.EntryV1(
                            V2SchemeConstants.APK_SIGNATURE_SCHEME_V2_BLOCK_ID,
                            AndroidSdkVersion.N,
                            Integer.MAX_VALUE,
                            0,
                            Collections.singletonList(
                                    signSingleV42Record(
                                            v2OnlyApk.length(),
                                            hashingInfo,
                                            apkDigest,
                                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                                            prefix)));
            File wrongKeyV2Idsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(wrongKeyV2Idsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(Collections.singletonList(wrongKeyV2Entry)),
                        out);
            }
            ApkVerifier.Result wrongV2Result =
                    verifyWithV4SignatureFile(v2OnlyApk, wrongKeyV2Idsig, AndroidSdkVersion.N);
            assertVerificationFailure(wrongV2Result, Issue.V4_SIG_V2_V3_SIGNERS_MISMATCH);

            V4ExtensionRegion.EntryV1 validV2Entry =
                    new V4ExtensionRegion.EntryV1(
                            V2SchemeConstants.APK_SIGNATURE_SCHEME_V2_BLOCK_ID,
                            AndroidSdkVersion.N,
                            Integer.MAX_VALUE,
                            0,
                            Collections.singletonList(
                                    signSingleV42Record(
                                            v2OnlyApk.length(),
                                            hashingInfo,
                                            apkDigest,
                                            FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                                            prefix)));
            File validV2Idsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(validV2Idsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(Collections.singletonList(validV2Entry)),
                        out);
            }
            ApkVerifier.Result validV2Result =
                    verifyWithV4SignatureFile(v2OnlyApk, validV2Idsig, AndroidSdkVersion.N);
            assertVerified(validV2Result);
            assertTrue(validV2Result.isVerifiedUsingV42ExtensionRegion());
        }
    }

    @Test
    public void verifyV42_nonOverlappingWrongKeyV32EntryWarnsAndOutOfWindowNotMarkedV42Verified()
            throws Exception {
        enableMlDsaForTest();
        // 1. A non-overlapping wrong-key V3.2 entry [37, 38] alongside a valid V3.2 entry
        //    [39, MAX] on a V3.2[39, MAX] APK must warn V42_SIG_UNMATCHED_ENTRY rather than error.
        ApkSigner.SignerConfig originalSigner =
                Resources.getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage classicalLineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig hybridClassical =
                Resources.getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, 39, classicalLineage);
        SigningCertificateLineage pqcLineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_ML_DSA_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig hybridPqc =
                Resources.getDefaultSignerConfigFromResources(
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME, false, 39, pqcLineage);
        ApkSigner.HybridSignerConfig hybrid39 =
                new ApkSigner.HybridSignerConfig.Builder()
                        .setClassicalSignerConfig(hybridClassical)
                        .setPqcSignerConfig(hybridPqc)
                        .setMinSdkVersion(39)
                        .build();
        File hybrid39Apk = mTemporaryFolder.newFile();
        File hybrid39Idsig = new File(hybrid39Apk.getCanonicalPath() + ".idsig");
        new ApkSigner.Builder(Collections.singletonList(originalSigner))
                .setInputApk(
                        DataSources.asDataSource(
                                ByteBuffer.wrap(
                                        Resources.toByteArray(getClass(), "original.apk"))))
                .setOutputApk(hybrid39Apk)
                .setV4SignatureOutputFile(hybrid39Idsig)
                .setV4ErrorReportingEnabled(true)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(true)
                .setHybridSignerConfig(hybrid39)
                .build()
                .sign();
        try (RandomAccessFile raf = new RandomAccessFile(hybrid39Idsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.HashingInfo hashingInfo =
                    V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4ExtensionRegion.EntryV1 validV32Entry =
                    (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
            V4ExtensionRegion.EntryV1 nonOverlappingWrongKey =
                    signV42Entry(
                            hybrid39Apk.length(),
                            hashingInfo,
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            38,
                            validV32Entry.signingInfos.get(0).apkDigest,
                            validV32Entry.signingInfos.get(1).apkDigest,
                            THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                            Resources.ML_DSA_87_CONSCRYPT_SIGNER_RESOURCE_NAME);
            File combinedIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(combinedIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(
                                Arrays.asList(nonOverlappingWrongKey, validV32Entry)),
                        out);
            }
            ApkVerifier.Result result = verifyWithV4SignatureFile(hybrid39Apk, combinedIdsig, null);
            assertVerified(result);
            assertTrue(result.isVerifiedUsingV42ExtensionRegion());
            assertVerificationWarning(result, Issue.V42_SIG_UNMATCHED_ENTRY);
        }

        // 2. Development builds at SDK >= 37 parse and select V4.2 entries even when unflagged, so
        //    a non-dev V3.2 [37, MAX] entry verified with maxCheckedPlatformVersion=37 reports
        //    isVerifiedUsingV42ExtensionRegion() == true, whereas an entry strictly above the
        //    checked window (hybrid39Apk [39, MAX] verified with maxCheckedPlatformVersion=37)
        //    reports false.
        byte[] apkBytes =
                Resources.toByteArray(getClass(), "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");
        File validIdsig =
                generateV42IdsigFile(
                        "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        ApkVerifier.Result max37Result =
                new ApkVerifier.Builder(DataSources.asDataSource(ByteBuffer.wrap(apkBytes)))
                        .setV4SignatureFile(validIdsig)
                        .setMaxCheckedPlatformVersion(AndroidSdkVersion.C)
                        .build()
                        .verify();
        assertVerified(max37Result);
        assertTrue(max37Result.isVerifiedUsingV4Scheme());
        assertTrue(max37Result.isVerifiedUsingV42ExtensionRegion());

        ApkVerifier.Result outOfWindowResult =
                new ApkVerifier.Builder(hybrid39Apk)
                        .setV4SignatureFile(hybrid39Idsig)
                        .setMaxCheckedPlatformVersion(AndroidSdkVersion.C)
                        .build()
                        .verify();
        assertVerified(outOfWindowResult);
        assertTrue(outOfWindowResult.isVerifiedUsingV4Scheme());
        assertFalse(outOfWindowResult.isVerifiedUsingV42ExtensionRegion());
    }

    @Test
    public void verifyV42_v31GapIssueSelection_distinguishesMissingV41FromMissingExtensionEntry()
            throws Exception {
        enableMlDsaForTest();
        // 1. V3.1 [33, 36] + V3.2 [37, MAX] with V3.2 extension entry present but NO V4.1 block:
        //    the uncovered gap starts at SDK 33 (<= 37) with no V4.1 block, so verification must
        //    fail with V41_SIG_NEEDS_TWO_SIGNERS (with zero format args).
        File idsigWithoutV41 =
                generateV42IdsigFile(
                        "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE);
        ApkVerifier.Result missingV41Result =
                verifyWithV4SignatureFile(
                        "v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk",
                        idsigWithoutV41,
                        null);
        assertVerificationFailure(missingV41Result, Issue.V41_SIG_NEEDS_TWO_SIGNERS);
        for (IssueWithParams error : missingV41Result.getErrors()) {
            if (error.getIssue() == Issue.V41_SIG_NEEDS_TWO_SIGNERS) {
                assertEquals(0, error.getParams().length);
            }
        }

        // 2. Multi-V3.1 (R1 [34, 38] covered by V4.1, R2 [39, MAX] uncovered) with NO V4.2
        //    extension entries: must fail with V42_SIG_MISSING_ENTRY_FOR_SIGNER rather than
        //    V41_SIG_NEEDS_TWO_SIGNERS.
        File multiV31Apk = signMultiV31Apk(34, 39);
        File idsigV41Only = mTemporaryFolder.newFile();
        try (RandomAccessFile apkRaf = new RandomAccessFile(multiV31Apk, "r")) {
            DataSource apkDs = DataSources.asDataSource(apkRaf);
            V4SchemeSigner.SignerConfig baseConfig =
                    new V4SchemeSigner.SignerConfig(
                            Collections.singletonList(
                                    buildApkSigningBlockSignerConfig(
                                            FIRST_RSA_2048_SIGNER_RESOURCE_NAME)),
                            Collections.emptyList(),
                            Collections.emptyList());
            File baseIdsig = mTemporaryFolder.newFile();
            V4SchemeSigner.generateV4Signature(
                    RunnablesExecutor.SINGLE_THREADED, apkDs, baseConfig, baseIdsig, null);
            try (RandomAccessFile idsigRaf = new RandomAccessFile(baseIdsig, "r")) {
                DataSource idsigDs = DataSources.asDataSource(idsigRaf);
                V4Signature v4Sig = V4Signature.readFrom(idsigDs).getFirst();
                V4Signature.HashingInfo hashingInfo =
                        V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
                V4Signature.SigningInfos origInfos =
                        V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
                V4Signature.SigningInfo v41Si =
                        signSingleV42Record(
                                apkDs.size(),
                                hashingInfo,
                                origInfos.signingInfo.apkDigest,
                                SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                                null);
                V4Signature.SigningInfoBlock v41Block =
                        new V4Signature.SigningInfoBlock(
                                V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                                v41Si.toByteArray());
                V4Signature v41Only =
                        new V4Signature(
                                v4Sig.version,
                                v4Sig.hashingInfo,
                                new V4Signature.SigningInfos(origInfos.signingInfo, v41Block)
                                        .toByteArray());
                try (FileOutputStream out = new FileOutputStream(idsigV41Only)) {
                    V4SchemeSigner.writeTreeElided(v41Only, out);
                }
            }
        }
        ApkVerifier.Result missingExtResult =
                verifyWithV4SignatureFile(multiV31Apk, idsigV41Only, null);
        assertVerificationFailure(missingExtResult, Issue.V42_SIG_MISSING_ENTRY_FOR_SIGNER);
    }

    @Test
    public void verifyV42_devReleaseV31WithExtensionEntry_verifiesWithoutFalseSdk37Gap()
            throws Exception {
        // Sign an APK with V3.0 (FIRST) + V3.1 targeting DEV_RELEASE (SECOND, encoded minSdk=37
        // with SIGNER_TARGETS_DEV_RELEASE_ATTR_ID). A hand-built idsig with default V4 (FIRST) and
        // a 0x1b93ad61 extension entry [37, MAX] (no V4.1 block) must verify without a false
        // V42_SIG_MISSING_ENTRY_FOR_SIGNER for [37, 37].
        ApkSigner.SignerConfig originalSigner =
                Resources.getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage2 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig devV31Signer =
                Resources.getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        V3SchemeConstants.DEV_RELEASE,
                        lineage2);
        File devV31Apk = mTemporaryFolder.newFile();
        new ApkSigner.Builder(Arrays.asList(originalSigner, devV31Signer))
                .setInputApk(
                        DataSources.asDataSource(
                                ByteBuffer.wrap(
                                        Resources.toByteArray(getClass(), "original.apk"))))
                .setOutputApk(devV31Apk)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(false)
                .build()
                .sign();
        File idsigFile =
                buildMultiV31IdsigFile(
                        devV31Apk,
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        37,
                        Integer.MAX_VALUE,
                        V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE);

        ApkVerifier.Result result = verifyWithV4SignatureFile(devV31Apk, idsigFile, null);
        assertVerified(result);
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(37, result.getV31SchemeSigners().get(0).getMinSdkVersion());
        assertTrue(result.getV31SchemeSigners().get(0).getSignerTargetsDevRelease());
        assertTrue(result.isVerifiedUsingV42ExtensionRegion());

        // An entry starting at 38 (leaving pre-bump Android D dev builds reporting SDK 37
        // uncovered) with no legacy V4.1 block must fail with V42_SIG_MISSING_ENTRY_FOR_SIGNER
        // for [37, 37].
        File gapAt37DevIdsig =
                buildMultiV31IdsigFile(
                        devV31Apk,
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        38,
                        Integer.MAX_VALUE,
                        0);
        ApkVerifier.Result gapAt37DevResult =
                verifyWithV4SignatureFile(devV31Apk, gapAt37DevIdsig, null);
        assertVerificationFailure(gapAt37DevResult, Issue.V42_SIG_MISSING_ENTRY_FOR_SIGNER);
        boolean foundSdk37Gap = false;
        for (IssueWithParams error : gapAt37DevResult.getErrors()) {
            if (error.getIssue() == Issue.V42_SIG_MISSING_ENTRY_FOR_SIGNER) {
                Object[] params = error.getParams();
                if (params.length == 3
                        && Integer.valueOf(V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID)
                                .equals(params[0])
                        && Integer.valueOf(37).equals(params[1])
                        && Integer.valueOf(37).equals(params[2])) {
                    foundSdk37Gap = true;
                }
            }
        }
        assertTrue(
                "Expected V42_SIG_MISSING_ENTRY_FOR_SIGNER for [37, 37], got: "
                        + gapAt37DevResult.getErrors(),
                foundSdk37Gap);
    }

    @Test
    public void verifyV42_legacyV41AndDevReleaseV31AtSdk38_enforcesDevFlagAndIgnoresUnknownBits()
            throws Exception {
        // Build an APK with V3.0 (FIRST, 28..34) + V3.1 R1 (SECOND, 35..38, release) + V3.1 R2
        // (THIRD, 38..MAX, dev-release). Put R1 in the legacy V4.1 SigningInfoBlock and R2 in a
        // 0x1b93ad61 [38, MAX] extension entry:
        // - flags=0x1 (TARGETS_DEV_RELEASE) and flags=0x3 (dev + unknown bit) must verify;
        // - flags=0x0 and flags=0x2 (only unknown bit) shadow R1 on REL 38 and must fail with
        //   V4_SIG_V2_V3_SIGNERS_MISMATCH.
        SigningCertificateLineage lineage12 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineage123 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        byte[] rawApkBytes = Resources.toByteArray(ApkSignerTest.class, "original.apk");
        DataSource rawApk = DataSources.asDataSource(ByteBuffer.wrap(rawApkBytes));
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(rawApk);
        DataSource beforeCentralDir = rawApk.slice(0, zipSections.getZipCentralDirectoryOffset());
        DataSource centralDir =
                rawApk.slice(
                        zipSections.getZipCentralDirectoryOffset(),
                        zipSections.getZipCentralDirectorySizeBytes());
        ByteBuffer eocdBuf =
                rawApk.getByteBuffer(
                        zipSections.getZipEndOfCentralDirectoryOffset(),
                        (int) (rawApk.size() - zipSections.getZipEndOfCentralDirectoryOffset()));

        ApkSigningBlockUtils.SignerConfig v30Sc =
                buildApkSigningBlockSignerConfig(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        v30Sc.minSdkVersion = AndroidSdkVersion.P;
        v30Sc.maxSdkVersion = 34;
        ApkSigningBlockUtils.SignerConfig v31R1 =
                buildApkSigningBlockSignerConfig(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        v31R1.minSdkVersion = 35;
        v31R1.maxSdkVersion = 38;
        v31R1.signingCertificateLineage = lineage12;
        ApkSigningBlockUtils.SignerConfig v31R2 =
                buildApkSigningBlockSignerConfig(THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
        v31R2.minSdkVersion = 38;
        v31R2.maxSdkVersion = Integer.MAX_VALUE;
        v31R2.signerTargetsDevRelease = true;
        v31R2.signingCertificateLineage = lineage123;

        ApkSigningBlockUtils.SigningSchemeBlockAndDigests v31Block =
                new com.android.apksig.internal.apk.v3.V3SchemeSigner.Builder(
                                beforeCentralDir,
                                centralDir,
                                DataSources.asDataSource(eocdBuf.slice()),
                                Arrays.asList(v31R1, v31R2))
                        .setBlockId(V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID)
                        .build()
                        .generateApkSignatureSchemeV3BlockAndDigests();
        ApkSigningBlockUtils.SigningSchemeBlockAndDigests v30Block =
                new com.android.apksig.internal.apk.v3.V3SchemeSigner.Builder(
                                beforeCentralDir,
                                centralDir,
                                DataSources.asDataSource(eocdBuf.slice()),
                                Collections.singletonList(v30Sc))
                        .setBlockId(V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID)
                        .build()
                        .generateApkSignatureSchemeV3BlockAndDigests();
        byte[] apkSigningBlock =
                ApkSigningBlockUtils.generateApkSigningBlock(
                        Arrays.asList(v30Block.signingSchemeBlock, v31Block.signingSchemeBlock));
        ByteBuffer updatedEocd = eocdBuf.duplicate();
        updatedEocd.order(java.nio.ByteOrder.LITTLE_ENDIAN);
        com.android.apksig.internal.zip.ZipUtils.setZipEocdCentralDirectoryOffset(
                updatedEocd, zipSections.getZipCentralDirectoryOffset() + apkSigningBlock.length);
        File overlapApk = mTemporaryFolder.newFile();
        try (FileOutputStream out = new FileOutputStream(overlapApk)) {
            beforeCentralDir.feed(
                    0, beforeCentralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            out.write(apkSigningBlock);
            centralDir.feed(
                    0, centralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            byte[] eocdBytes = new byte[updatedEocd.remaining()];
            updatedEocd.get(eocdBytes);
            out.write(eocdBytes);
        }

        for (int validFlags : new int[] {V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE, 0x3}) {
            File validIdsig =
                    buildMultiV31IdsigFile(
                            overlapApk,
                            FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                            38,
                            Integer.MAX_VALUE,
                            validFlags);
            ApkVerifier.Result validResult =
                    verifyWithV4SignatureFile(overlapApk, validIdsig, AndroidSdkVersion.P);
            assertVerified(validResult);
            assertTrue(validResult.isVerifiedUsingV42ExtensionRegion());
            assertEquals(validFlags, validResult.getV42Entries().get(0).getFlags());
            assertTrue(validResult.getV42Entries().get(0).targetsDevRelease());
        }

        for (int unflagged : new int[] {0, 0x2}) {
            File shadowingIdsig =
                    buildMultiV31IdsigFile(
                            overlapApk,
                            FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                            38,
                            Integer.MAX_VALUE,
                            unflagged);
            ApkVerifier.Result shadowingResult =
                    verifyWithV4SignatureFile(overlapApk, shadowingIdsig, AndroidSdkVersion.P);
            assertVerificationFailure(shadowingResult, Issue.V4_SIG_V2_V3_SIGNERS_MISMATCH);
        }
    }

    @Test
    public void verifyV42_nonDevV32WithDevFlagSet_reportsMissingEntryError() throws Exception {
        enableMlDsaForTest();
        // Use a non-dev SDK version strictly above DEV_RELEASE so DefaultApkSignerEngine emits
        // a non-dev V3.2 signer and non-dev V4.2 entry. A dev-flagged [targetSdk, MAX] entry
        // (0x1 or 0x3) cannot cover it because REL targetSdk skips dev-flagged entries with
        // minSdk == targetSdk. An entry with flags=0x0 or 0x2 (only unknown bit) verifies cleanly.
        int targetSdk = V3SchemeConstants.DEV_RELEASE + 1;
        ApkSigner.SignerConfig originalSigner =
                Resources.getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage classicalLineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig hybridClassical =
                Resources.getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, targetSdk, classicalLineage);
        SigningCertificateLineage pqcLineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_ML_DSA_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig hybridPqc =
                Resources.getDefaultSignerConfigFromResources(
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME, false, targetSdk, pqcLineage);
        ApkSigner.HybridSignerConfig hybridNonDev =
                new ApkSigner.HybridSignerConfig.Builder()
                        .setClassicalSignerConfig(hybridClassical)
                        .setPqcSignerConfig(hybridPqc)
                        .setMinSdkVersion(targetSdk)
                        .build();
        File hybridNonDevApk = mTemporaryFolder.newFile();
        File baseIdsig = new File(hybridNonDevApk.getCanonicalPath() + ".idsig");
        new ApkSigner.Builder(Collections.singletonList(originalSigner))
                .setInputApk(
                        DataSources.asDataSource(
                                ByteBuffer.wrap(Resources.toByteArray(getClass(), "original.apk"))))
                .setOutputApk(hybridNonDevApk)
                .setV4SignatureOutputFile(baseIdsig)
                .setV4ErrorReportingEnabled(true)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(true)
                .setHybridSignerConfig(hybridNonDev)
                .build()
                .sign();

        try (RandomAccessFile raf = new RandomAccessFile(baseIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.HashingInfo hashingInfo =
                    V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            V4ExtensionRegion.EntryV1 baseEntry =
                    (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
            assertEquals(targetSdk, baseEntry.minSdkVersion);
            assertEquals(0, baseEntry.flags);

            for (int devFlags : new int[] {V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE, 0x3}) {
                V4ExtensionRegion.EntryV1 devFlaggedEntry =
                        signV42Entry(
                                hybridNonDevApk.length(),
                                hashingInfo,
                                V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                                targetSdk,
                                Integer.MAX_VALUE,
                                devFlags,
                                baseEntry.signingInfos.get(0).apkDigest,
                                baseEntry.signingInfos.get(1).apkDigest,
                                SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                                ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
                File badIdsig = mTemporaryFolder.newFile();
                try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                    V4SchemeSigner.writeTreeElided(
                            v4Sig,
                            V4ExtensionRegion.serialize(Collections.singletonList(devFlaggedEntry)),
                            out);
                }
                ApkVerifier.Result badResult =
                        verifyWithV4SignatureFile(hybridNonDevApk, badIdsig, null);
                assertVerificationFailure(badResult, Issue.V42_SIG_MISSING_ENTRY_FOR_SIGNER);
            }

            // Unknown flag bit 0x2 alone is ignored, so the entry covers REL targetSdk just like
            // flags=0.
            V4ExtensionRegion.EntryV1 unknownBitEntry =
                    signV42Entry(
                            hybridNonDevApk.length(),
                            hashingInfo,
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            targetSdk,
                            Integer.MAX_VALUE,
                            0x2,
                            baseEntry.signingInfos.get(0).apkDigest,
                            baseEntry.signingInfos.get(1).apkDigest,
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            File unknownBitIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(unknownBitIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(Collections.singletonList(unknownBitEntry)),
                        out);
            }
            ApkVerifier.Result unknownBitResult =
                    verifyWithV4SignatureFile(hybridNonDevApk, unknownBitIdsig, null);
            assertVerified(unknownBitResult);
            assertEquals(0x2, unknownBitResult.getV42Entries().get(0).getFlags());
            assertFalse(unknownBitResult.getV42Entries().get(0).targetsDevRelease());
        }
    }

    @Test
    public void verifyV42_devReleaseV31EncodedMin38_enforcesCoverageAtSdk38() throws Exception {
        // Build an APK with V3.0 (FIRST, 28..MAX) + V3.1 targeting a dev release with encoded
        // minSdkVersion=38 (SECOND, 38..MAX, SIGNER_TARGETS_DEV_RELEASE_ATTR_ID set).
        // Because pre-bump dev devices at SDK_INT == 38 select V3.1 and read V4.2 entries,
        // coverage must start at 38 (not 39).
        SigningCertificateLineage lineage2 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        byte[] rawApkBytes = Resources.toByteArray(ApkSignerTest.class, "original.apk");
        DataSource rawApk = DataSources.asDataSource(ByteBuffer.wrap(rawApkBytes));
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(rawApk);
        DataSource beforeCentralDir =
                rawApk.slice(0, zipSections.getZipCentralDirectoryOffset());
        DataSource centralDir =
                rawApk.slice(
                        zipSections.getZipCentralDirectoryOffset(),
                        zipSections.getZipCentralDirectorySizeBytes());
        ByteBuffer eocdBuf =
                rawApk.getByteBuffer(
                        zipSections.getZipEndOfCentralDirectoryOffset(),
                        (int)
                                (rawApk.size()
                                        - zipSections.getZipEndOfCentralDirectoryOffset()));

        ApkSigningBlockUtils.SignerConfig v30Sc =
                buildApkSigningBlockSignerConfig(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        v30Sc.minSdkVersion = AndroidSdkVersion.P;
        v30Sc.maxSdkVersion = Integer.MAX_VALUE;
        ApkSigningBlockUtils.SignerConfig v31Sc =
                buildApkSigningBlockSignerConfig(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        v31Sc.minSdkVersion = 38;
        v31Sc.maxSdkVersion = Integer.MAX_VALUE;
        v31Sc.signerTargetsDevRelease = true;
        v31Sc.signingCertificateLineage = lineage2;

        ApkSigningBlockUtils.SigningSchemeBlockAndDigests v31Block =
                new com.android.apksig.internal.apk.v3.V3SchemeSigner.Builder(
                                beforeCentralDir,
                                centralDir,
                                DataSources.asDataSource(eocdBuf.slice()),
                                Collections.singletonList(v31Sc))
                        .setBlockId(V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID)
                        .build()
                        .generateApkSignatureSchemeV3BlockAndDigests();
        // Omit setMinSdkVersionForV31(38) because V3SchemeSigner.Builder maps DEV_RELEASE (38)
        // to PROD_RELEASE (37); V3SchemeVerifier only warns when the stripping attribute is absent.
        ApkSigningBlockUtils.SigningSchemeBlockAndDigests v30Block =
                new com.android.apksig.internal.apk.v3.V3SchemeSigner.Builder(
                                beforeCentralDir,
                                centralDir,
                                DataSources.asDataSource(eocdBuf.slice()),
                                Collections.singletonList(v30Sc))
                        .setBlockId(V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID)
                        .build()
                        .generateApkSignatureSchemeV3BlockAndDigests();
        byte[] apkSigningBlock =
                ApkSigningBlockUtils.generateApkSigningBlock(
                        Arrays.asList(v30Block.signingSchemeBlock, v31Block.signingSchemeBlock));
        ByteBuffer updatedEocd = eocdBuf.duplicate();
        updatedEocd.order(java.nio.ByteOrder.LITTLE_ENDIAN);
        com.android.apksig.internal.zip.ZipUtils.setZipEocdCentralDirectoryOffset(
                updatedEocd, zipSections.getZipCentralDirectoryOffset() + apkSigningBlock.length);
        File dev38Apk = mTemporaryFolder.newFile();
        try (FileOutputStream out = new FileOutputStream(dev38Apk)) {
            beforeCentralDir.feed(
                    0, beforeCentralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            out.write(apkSigningBlock);
            centralDir.feed(
                    0, centralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            byte[] eocdBytes = new byte[updatedEocd.remaining()];
            updatedEocd.get(eocdBytes);
            out.write(eocdBytes);
        }

        // 1. Entry [39, MAX] leaves SDK 38 uncovered and must fail with [38, 38].
        File gapIdsig =
                buildMultiV31IdsigFile(
                        dev38Apk,
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        39,
                        Integer.MAX_VALUE);
        ApkVerifier.Result gapResult =
                verifyWithV4SignatureFile(dev38Apk, gapIdsig, AndroidSdkVersion.P);
        assertVerificationFailure(gapResult, Issue.V42_SIG_MISSING_ENTRY_FOR_SIGNER);
        boolean foundSdk38Gap = false;
        for (IssueWithParams error : gapResult.getErrors()) {
            if (error.getIssue() == Issue.V42_SIG_MISSING_ENTRY_FOR_SIGNER) {
                Object[] params = error.getParams();
                if (params.length == 3
                        && Integer.valueOf(V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID)
                                .equals(params[0])
                        && Integer.valueOf(38).equals(params[1])
                        && Integer.valueOf(38).equals(params[2])) {
                    foundSdk38Gap = true;
                }
            }
        }
        assertTrue(
                "Expected V42_SIG_MISSING_ENTRY_FOR_SIGNER for [38, 38], got: "
                        + gapResult.getErrors(),
                foundSdk38Gap);

        // 2. Entry [38, MAX] covers SDK 38+ and must verify cleanly.
        File validIdsig =
                buildMultiV31IdsigFile(
                        dev38Apk,
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        38,
                        Integer.MAX_VALUE);
        ApkVerifier.Result validResult =
                verifyWithV4SignatureFile(dev38Apk, validIdsig, AndroidSdkVersion.P);
        assertVerified(validResult);
        assertTrue(validResult.isVerifiedUsingV31Scheme());
        assertEquals(38, validResult.getV31SchemeSigners().get(0).getMinSdkVersion());
        assertTrue(validResult.getV31SchemeSigners().get(0).getSignerTargetsDevRelease());
        assertTrue(validResult.isVerifiedUsingV42ExtensionRegion());
    }

    @Test
    public void verifyV42_devFlaggedV30Entry_verifiesCertAndDigestAgainstV30() throws Exception {
        byte[] origApkBytes = Resources.toByteArray(getClass(), "original.apk");
        ApkSigner.SignerConfig v30Signer =
                Resources.getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        File v30Apk = mTemporaryFolder.newFile();
        File baseIdsig = new File(v30Apk.getCanonicalPath() + ".idsig");
        new ApkSigner.Builder(Collections.singletonList(v30Signer))
                .setInputApk(DataSources.asDataSource(ByteBuffer.wrap(origApkBytes)))
                .setOutputApk(v30Apk)
                .setV4SignatureOutputFile(baseIdsig)
                .setV4ErrorReportingEnabled(true)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(true)
                .build()
                .sign();

        try (RandomAccessFile raf = new RandomAccessFile(baseIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.HashingInfo hashingInfo =
                    V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
            byte[] apkDigest =
                    V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos)
                            .signingInfo
                            .apkDigest;
            byte[] prefix =
                    V4ExtensionRegion.buildV1PrefixBytes(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID,
                            AndroidSdkVersion.C,
                            AndroidSdkVersion.C,
                            V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE,
                            1);

            // 1. Valid dev-flagged 0xf05368c0 entry [37, 37] matches V3.0 cert and digest.
            V4ExtensionRegion.EntryV1 validEntry =
                    new V4ExtensionRegion.EntryV1(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID,
                            AndroidSdkVersion.C,
                            AndroidSdkVersion.C,
                            V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE,
                            Collections.singletonList(
                                    signSingleV42Record(
                                            v30Apk.length(),
                                            hashingInfo,
                                            apkDigest,
                                            FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                                            prefix)));
            File validIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(validIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(Collections.singletonList(validEntry)),
                        out);
            }
            ApkVerifier.Result validResult = verifyWithV4SignatureFile(v30Apk, validIdsig, null);
            assertVerified(validResult);
            assertTrue(validResult.isVerifiedUsingV3Scheme());
            assertTrue(validResult.isVerifiedUsingV42ExtensionRegion());
            assertEquals(1, validResult.getV42Entries().size());
            assertEquals(
                    V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE,
                    validResult.getV42Entries().get(0).getFlags());
            assertTrue(validResult.getV42Entries().get(0).targetsDevRelease());
            for (IssueWithParams warning : validResult.getWarnings()) {
                assertFalse(warning.getIssue() == Issue.V42_SIG_UNMATCHED_ENTRY);
            }

            // 2. Wrong signing certificate in the dev-flagged 0xf05368c0 entry fails cross-check.
            V4ExtensionRegion.EntryV1 wrongCertEntry =
                    new V4ExtensionRegion.EntryV1(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID,
                            AndroidSdkVersion.C,
                            AndroidSdkVersion.C,
                            V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE,
                            Collections.singletonList(
                                    signSingleV42Record(
                                            v30Apk.length(),
                                            hashingInfo,
                                            apkDigest,
                                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                                            prefix)));
            File wrongCertIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(wrongCertIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(Collections.singletonList(wrongCertEntry)),
                        out);
            }
            ApkVerifier.Result wrongCertResult =
                    verifyWithV4SignatureFile(v30Apk, wrongCertIdsig, null);
            assertVerificationFailure(wrongCertResult, Issue.V4_SIG_V2_V3_SIGNERS_MISMATCH);

            // 3. Mismatched APK digest in the dev-flagged 0xf05368c0 entry fails cross-check.
            byte[] wrongDigest = apkDigest.clone();
            wrongDigest[0] ^= 0x01;
            V4ExtensionRegion.EntryV1 wrongDigestEntry =
                    new V4ExtensionRegion.EntryV1(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID,
                            AndroidSdkVersion.C,
                            AndroidSdkVersion.C,
                            V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE,
                            Collections.singletonList(
                                    signSingleV42Record(
                                            v30Apk.length(),
                                            hashingInfo,
                                            wrongDigest,
                                            FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                                            prefix)));
            File wrongDigestIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(wrongDigestIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(Collections.singletonList(wrongDigestEntry)),
                        out);
            }
            ApkVerifier.Result wrongDigestResult =
                    verifyWithV4SignatureFile(v30Apk, wrongDigestIdsig, null);
            assertVerificationFailure(wrongDigestResult, Issue.V4_SIG_V2_V3_DIGESTS_MISMATCH);
        }
    }

    @Test
    public void verifyV4_pqcInLegacyDefaultSlot_failsApkVerifierAndIncludesDiagnostics()
            throws Exception {
        File baseIdsig =
                generateV42IdsigFile(
                        "original.apk",
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        null,
                        null,
                        null,
                        0,
                        0);
        try (RandomAccessFile raf = new RandomAccessFile(baseIdsig, "r")) {
            V4Signature origSig = V4Signature.readFrom(DataSources.asDataSource(raf)).getFirst();
            V4Signature.SigningInfo mlDsaLegacyStub =
                    new V4Signature.SigningInfo(
                            new byte[32],
                            new byte[] {0x01},
                            new byte[0],
                            new byte[] {0x01},
                            SignatureAlgorithm.ML_DSA.getId(),
                            new byte[] {0x01});
            V4Signature badSig =
                    new V4Signature(
                            origSig.version,
                            origSig.hashingInfo,
                            new V4Signature.SigningInfos(mlDsaLegacyStub).toByteArray());
            File badIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                V4SchemeSigner.writeTreeElided(badSig, out);
            }
            ApkVerifier.Result result = verifyWithV4SignatureFile("original.apk", badIdsig, null);
            assertVerificationFailure(result, Issue.V4_SIG_PQC_IN_LEGACY_SLOT);
            try {
                assertVerified(result);
                fail("Expected AssertionError from assertVerified");
            } catch (AssertionError expected) {
                assertTrue(
                        "Expected per-signer V4 diagnostic in failure message, got: "
                                + expected.getMessage(),
                        expected.getMessage().contains("APK Signature Scheme v4 signer #1:")
                                && expected.getMessage().contains("V4_SIG_PQC_IN_LEGACY_SLOT"));
            }
        }
    }

    @Test
    public void verifyV42_multiV31NegativeCases_swappedDigestsMissingR2AndWrongV41BlockSigner()
            throws Exception {
        // 1. Swapped per-signer V3.1 digests (RSA-2048 32-byte digest placed in RSA-4096's
        //    0x1b93ad61 extension entry) must fail with V4_SIG_V2_V3_DIGESTS_MISMATCH.
        SigningCertificateLineage.SignerConfig firstLineageConfig =
                Resources.toLineageSignerConfig(
                        ApkSignerTest.class, FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig secondLineageConfig =
                Resources.toLineageSignerConfig(
                        ApkSignerTest.class, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig thirdLineageConfig =
                Resources.toLineageSignerConfig(
                        ApkSignerTest.class, THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig fourthLineageConfig =
                Resources.toLineageSignerConfig(
                        ApkSignerTest.class, Resources.FIRST_RSA_4096_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage12 =
                new SigningCertificateLineage.Builder(firstLineageConfig, secondLineageConfig)
                        .build();
        SigningCertificateLineage lineage124 =
                lineage12.spawnDescendant(secondLineageConfig, fourthLineageConfig);

        ApkSigner.SignerConfig originalSigner =
                Resources.getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig r1Rsa2048At35 =
                Resources.getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, 35, lineage12);
        ApkSigner.SignerConfig r2Rsa4096At39 =
                Resources.getDefaultSignerConfigFromResources(
                        Resources.FIRST_RSA_4096_SIGNER_RESOURCE_NAME, false, 39, lineage124);

        File twoV31Apk = mTemporaryFolder.newFile();
        File twoV31Idsig = new File(twoV31Apk.getCanonicalPath() + ".idsig");
        new ApkSigner.Builder(Arrays.asList(originalSigner, r1Rsa2048At35, r2Rsa4096At39))
                .setInputApk(
                        DataSources.asDataSource(
                                ByteBuffer.wrap(
                                        Resources.toByteArray(getClass(), "original.apk"))))
                .setOutputApk(twoV31Apk)
                .setV4SignatureOutputFile(twoV31Idsig)
                .setV4ErrorReportingEnabled(true)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(true)
                .build()
                .sign();

        // Build an .idsig where the 0x1b93ad61 extension entry for FIRST_RSA_4096 (which expects a
        // 64-byte CHUNKED_SHA512 digest) is signed over R1's 32-byte CHUNKED_SHA256 digest.
        try (RandomAccessFile idsigRaf = new RandomAccessFile(twoV31Idsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(idsigRaf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.HashingInfo hashingInfo =
                    V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
            V4Signature.SigningInfos origInfos =
                    V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
            byte[] sha256Digest =
                    V4Signature.SigningInfo.fromByteArray(
                                    origInfos.signingInfoBlocks[0].signingInfo)
                            .apkDigest;
            byte[] prefix =
                    V4ExtensionRegion.buildV1PrefixBytes(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                            39,
                            Integer.MAX_VALUE,
                            0,
                            1);
            ApkSigningBlockUtils.SignerConfig rsa4096Sc = new ApkSigningBlockUtils.SignerConfig();
            rsa4096Sc.keyConfig = r2Rsa4096At39.getKeyConfig();
            rsa4096Sc.certificates = r2Rsa4096At39.getCertificates();
            rsa4096Sc.signatureAlgorithms =
                    Collections.singletonList(SignatureAlgorithm.RSA_PKCS1_V1_5_WITH_SHA512);
            X509Certificate cert4096 = rsa4096Sc.certificates.get(0);
            byte[] encodedCert = cert4096.getEncoded();
            byte[] encodedPubKey = ApkSigningBlockUtils.encodePublicKey(cert4096.getPublicKey());
            V4Signature.SigningInfo unsignedSwapped =
                    new V4Signature.SigningInfo(
                            sha256Digest, encodedCert, new byte[0], encodedPubKey, -1, null);
            byte[] signedData =
                    V4Signature.getSignedDataV42(
                            twoV31Apk.length(), hashingInfo, unsignedSwapped, prefix);
            List<Pair<Integer, byte[]>> sigs =
                    ApkSigningBlockUtils.generateSignaturesOverData(rsa4096Sc, signedData);
            V4Signature.SigningInfo swappedRecord =
                    new V4Signature.SigningInfo(
                            sha256Digest,
                            encodedCert,
                            new byte[0],
                            encodedPubKey,
                            sigs.get(0).getFirst(),
                            sigs.get(0).getSecond());
            V4ExtensionRegion.EntryV1 swappedEntry =
                    new V4ExtensionRegion.EntryV1(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                            39,
                            Integer.MAX_VALUE,
                            0,
                            Collections.singletonList(swappedRecord));
            assertArrayEquals(prefix, swappedEntry.encodePrefix());
            File swappedIdsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(swappedIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(Collections.singletonList(swappedEntry)),
                        out);
            }
            assertVerificationFailure(
                    verifyWithV4SignatureFile(twoV31Apk, swappedIdsig, null),
                    Issue.V4_SIG_V2_V3_DIGESTS_MISMATCH);
        }

        // 2. 3 V3.1 signers (R1 at 35, R2 at 39, R3 at 41) where R2 entry [39, 40] is missing
        //    while R1 (in V4.1 block) and R3 ([41, MAX_VALUE] in extension entry) are present
        //    must fail with V42_SIG_MISSING_ENTRY_FOR_SIGNER.
        SigningCertificateLineage lineage123 =
                lineage12.spawnDescendant(secondLineageConfig, thirdLineageConfig);
        SigningCertificateLineage lineage1234 =
                lineage123.spawnDescendant(thirdLineageConfig, fourthLineageConfig);
        ApkSigner.SignerConfig r2At39 =
                Resources.getDefaultSignerConfigFromResources(
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, 39, lineage123);
        ApkSigner.SignerConfig r3At41 =
                Resources.getDefaultSignerConfigFromResources(
                        Resources.FIRST_RSA_4096_SIGNER_RESOURCE_NAME, false, 41, lineage1234);
        File threeV31Apk = mTemporaryFolder.newFile();
        File threeV31Idsig = new File(threeV31Apk.getCanonicalPath() + ".idsig");
        new ApkSigner.Builder(Arrays.asList(originalSigner, r1Rsa2048At35, r2At39, r3At41))
                .setInputApk(
                        DataSources.asDataSource(
                                ByteBuffer.wrap(
                                        Resources.toByteArray(getClass(), "original.apk"))))
                .setOutputApk(threeV31Apk)
                .setV4SignatureOutputFile(threeV31Idsig)
                .setV4ErrorReportingEnabled(true)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(true)
                .build()
                .sign();
        try (RandomAccessFile idsigRaf = new RandomAccessFile(threeV31Idsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(idsigRaf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            // Keep only the R3 entry (minSdkVersion == 41), dropping the R2 entry
            // (minSdkVersion == 39).
            List<V4ExtensionRegion.EntryV1> onlyR3Entries = new ArrayList<>();
            for (V4ExtensionRegion.Entry entry : extResult.entries) {
                assertTrue(entry instanceof V4ExtensionRegion.EntryV1);
                if (entry.minSdkVersion == 41) {
                    onlyR3Entries.add((V4ExtensionRegion.EntryV1) entry);
                }
            }
            assertEquals(1, onlyR3Entries.size());
            File missingR2Idsig = mTemporaryFolder.newFile();
            try (FileOutputStream out = new FileOutputStream(missingR2Idsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig, V4ExtensionRegion.serialize(onlyR3Entries), out);
            }
            assertVerificationFailure(
                    verifyWithV4SignatureFile(threeV31Apk, missingR2Idsig, null),
                    Issue.V42_SIG_MISSING_ENTRY_FOR_SIGNER);
        }

        // 3. 2 V3.1 signers (R1 at 35, R2 at 39) where the legacy V4.1 SigningInfoBlock holds R2
        //    instead of R1 and R1 is missing must fail with V42_SIG_MISSING_ENTRY_FOR_SIGNER.
        File r1R2Apk = signMultiV31Apk(35, 39);
        try (RandomAccessFile apkRaf = new RandomAccessFile(r1R2Apk, "r")) {
            DataSource apkDs = DataSources.asDataSource(apkRaf);
            ApkSigningBlockUtils.SignerConfig r2InV41 =
                    buildApkSigningBlockSignerConfig(THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
            r2InV41.minSdkVersion = 39;
            r2InV41.maxSdkVersion = Integer.MAX_VALUE;
            V4SchemeSigner.SignerConfig wrongV41BlockConfig =
                    new V4SchemeSigner.SignerConfig(
                            Collections.singletonList(
                                    buildApkSigningBlockSignerConfig(
                                            FIRST_RSA_2048_SIGNER_RESOURCE_NAME)),
                            Collections.singletonList(r2InV41),
                            Collections.singletonList(
                                    new V4SchemeSigner.ExtensionEntryConfig(
                                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                                            39,
                                            Integer.MAX_VALUE,
                                            Collections.singletonList(r2InV41))));
            File wrongV41Idsig = mTemporaryFolder.newFile();
            V4SchemeSigner.generateV4Signature(
                    RunnablesExecutor.SINGLE_THREADED,
                    apkDs,
                    wrongV41BlockConfig,
                    wrongV41Idsig,
                    null);
            assertVerificationFailure(
                    verifyWithV4SignatureFile(r1R2Apk, wrongV41Idsig, null),
                    Issue.V42_SIG_MISSING_ENTRY_FOR_SIGNER);
        }
    }

    @Test(expected = IOException.class)
    public void verify_largeFileSize_doesNotFailWithOOMError() throws Exception {
        // TODO(b/319479290) make the test run with a specific max heap size
        assumeTrue(Runtime.getRuntime().maxMemory() < 2016310387L); // 2gb
        // During V1 signature verification, each file needs to be uncompressed to calculate
        // its digest; the verifier uses the file size from the central directory record to
        // determine the size of the byte[] to allocate. If there is not sufficient memory
        // in the heap for the allocation, the verification should fail with an exception
        // instead of an OutOfMemoryError. This test uses an APK where the size of the
        // MANIFEST.MF is reported as 2016310387.
        verify("incorrect-manifest-size.apk");
    }

    @Test(expected = ApkFormatException.class)
    public void verify_invalidApk_throwsApkFormatException() throws Exception {
        // This is just some random bytes and thus an invalid manifest
        verify("invalid_manifest.apk");
    }

    @Test
    public void verify_apkWithZip64Records_verifiesSuccessfully() throws Exception {
        // When any of the fields in the Local File Header or Central Directory Record exceed
        // the value that can be stored in 32-bits, then the value is written as 0xffffffff and
        // the actual value is written to the Zip64 record within the extra field of the current
        // block; for APKs, these fields are uncompressed size, compressed size, and local file
        // header offset. This test uses an APK with assets records that have been modified to
        // write the 0xffffffff values for combinations of these fields in both the local file
        // header as well as the central directory record; the actual size of these fields is then
        // written in the corresponding field in the Zip64 record.
        ApkVerifier.Result result = verify("v1v2v3-with-zip64-records.apk");

        assertVerified(result);
    }

    @Test
    public void compareMatchingDigests() throws Exception {
        Map<ContentDigestAlgorithm, byte[]> firstDigest = new HashMap<>();
        firstDigest.put(ContentDigestAlgorithm.SHA256,
                RSA_2048_CERT_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));
        firstDigest.put(ContentDigestAlgorithm.CHUNKED_SHA256,
                RSA_2048_CHUNKED_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));

        Map<ContentDigestAlgorithm, byte[]> secondDigest = new HashMap<>();
        secondDigest.put(ContentDigestAlgorithm.SHA256,
                RSA_2048_CERT_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));
        secondDigest.put(ContentDigestAlgorithm.CHUNKED_SHA256,
                RSA_2048_CHUNKED_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));

        assertTrue(ApkVerifier.compareDigests(firstDigest, secondDigest));
    }

    @Test
    public void compareMatchingIntersectionDigests() throws Exception {
        Map<ContentDigestAlgorithm, byte[]> firstDigest = new HashMap<>();
        firstDigest.put(ContentDigestAlgorithm.SHA256,
                RSA_2048_CERT_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));
        firstDigest.put(ContentDigestAlgorithm.CHUNKED_SHA256,
                RSA_2048_CHUNKED_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));

        Map<ContentDigestAlgorithm, byte[]> secondDigest = new HashMap<>();
        secondDigest.put(ContentDigestAlgorithm.SHA256,
                RSA_2048_CERT_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));
        secondDigest.put(ContentDigestAlgorithm.VERITY_CHUNKED_SHA256,
                RSA_2048_CHUNKED_SHA256_DIGEST_FROM_INCORRECTLY_SIGNED_APK
                        .getBytes(StandardCharsets.UTF_8));

        assertTrue(ApkVerifier.compareDigests(firstDigest, secondDigest));
    }

    @Test
    public void compareNoIntersectionDigests() throws Exception {
        Map<ContentDigestAlgorithm, byte[]> firstDigest = new HashMap<>();
        firstDigest.put(ContentDigestAlgorithm.CHUNKED_SHA256,
                RSA_2048_CHUNKED_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));

        Map<ContentDigestAlgorithm, byte[]> secondDigest = new HashMap<>();
        secondDigest.put(ContentDigestAlgorithm.SHA256,
                RSA_2048_CERT_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));

        assertTrue(!ApkVerifier.compareDigests(firstDigest, secondDigest));
    }

    @Test
    public void compareNotMatchingDigests() throws Exception {
        Map<ContentDigestAlgorithm, byte[]> firstDigest = new HashMap<>();
        firstDigest.put(ContentDigestAlgorithm.SHA256,
                RSA_2048_CHUNKED_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));
        firstDigest.put(ContentDigestAlgorithm.CHUNKED_SHA256,
                RSA_2048_CERT_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));

        Map<ContentDigestAlgorithm, byte[]> secondDigest = new HashMap<>();
        secondDigest.put(ContentDigestAlgorithm.SHA256,
                RSA_2048_CERT_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));
        secondDigest.put(ContentDigestAlgorithm.CHUNKED_SHA256,
                RSA_2048_CHUNKED_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));

        assertTrue(!ApkVerifier.compareDigests(firstDigest, secondDigest));
    }

    @Test
    public void comparePartiallyNotMatchingDigests() throws Exception {
        Map<ContentDigestAlgorithm, byte[]> firstDigest = new HashMap<>();
        firstDigest.put(ContentDigestAlgorithm.SHA256,
                RSA_2048_CHUNKED_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));
        firstDigest.put(ContentDigestAlgorithm.CHUNKED_SHA256,
                RSA_2048_CERT_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));

        Map<ContentDigestAlgorithm, byte[]> secondDigest = new HashMap<>();
        secondDigest.put(ContentDigestAlgorithm.SHA256,
                RSA_2048_CHUNKED_SHA256_DIGEST.getBytes(StandardCharsets.UTF_8));
        secondDigest.put(ContentDigestAlgorithm.CHUNKED_SHA256,
                RSA_2048_CHUNKED_SHA256_DIGEST_FROM_INCORRECTLY_SIGNED_APK
                        .getBytes(StandardCharsets.UTF_8));

        assertTrue(!ApkVerifier.compareDigests(firstDigest, secondDigest));
    }

    @Test
    public void testVerifyAllSignatures_v1V2V3MinSdk24_allSignaturesVerified() throws Exception {
        // The verify all signatures option is intended to report all signatures present in an APK
        // even if that signature will never be verified by the supported platform versions. For
        // instance, an APK with a V1 and v2 signature would never have the V1 signature verified by
        // a platform when the minSdkVersion is set to 24 since all platform versions will use at
        // least the v2 signature. This test verifies that the verify all signatures option will
        // still return the v1 signature for an APK with a minSdkVersion of 24.
        byte[] apkBytes = Resources.toByteArray(getClass(), "v1v2v3-rsa-2048-minSdk24.apk");

        ApkVerifier.Result result =
                new ApkVerifier.Builder(DataSources.asDataSource(ByteBuffer.wrap(apkBytes)))
                        .setVerifyAllSignatures(true)
                        .build()
                        .verify();

        assertVerified(result);
        assertTrue(result.getV1SchemeSigners().size() > 0);
        assertTrue(result.getV2SchemeSigners().size() > 0);
        assertTrue(result.getV3SchemeSigners().size() > 0);
    }

    @Test
    public void testVerifyAllSignatures_v2V3MinSdk24_verifiesWithoutV1() throws Exception {
        // When an APK has a minSdkVersion of 24 and does not have a v1 signature, the verify all
        // signatures option should report the v2 and v3 signatures and not fail due to the missing
        // v1 signature.
        byte[] apkBytes = Resources.toByteArray(getClass(), "v2v3-rsa-2048-minSdk24.apk");

        ApkVerifier.Result result =
                new ApkVerifier.Builder(DataSources.asDataSource(ByteBuffer.wrap(apkBytes)))
                        .setVerifyAllSignatures(true)
                        .build()
                        .verify();

        assertVerified(result);
        assertTrue(result.getV1SchemeSigners().isEmpty());
        assertTrue(result.getV2SchemeSigners().size() > 0);
        assertTrue(result.getV3SchemeSigners().size() > 0);
        // Ensure no "missing" errors were merged into the main result.
        for (IssueWithParams error : result.getErrors()) {
            if (error.getIssue() == Issue.JAR_SIG_NO_SIGNATURES
                    || error.getIssue() == Issue.JAR_SIG_NO_MANIFEST) {
                fail("Result should not contain missing V1 errors when V1 is not required");
            }
        }
    }

    @Test
    public void testVerifyAllSignaturesDisabled_v1V2V3MinSdk24_v1Ignored() throws Exception {
        // When an APK has a minSdkVersion of 24 and a v1, v2, and v3 signature, but the verify all
        // signatures option is not set, then the v1 signature should still be ignored as before.
        byte[] apkBytes = Resources.toByteArray(getClass(), "v1v2v3-rsa-2048-minSdk24.apk");

        ApkVerifier.Result result =
                new ApkVerifier.Builder(DataSources.asDataSource(ByteBuffer.wrap(apkBytes)))
                        .build()
                        .verify();

        assertVerified(result);
        assertTrue(result.getV1SchemeSigners().isEmpty());
        assertTrue(result.getV2SchemeSigners().size() > 0);
        assertTrue(result.getV3SchemeSigners().size() > 0);
    }

    @Test
    public void testVerifyAllSignatures_v2V3MinSdk23_failsV1Required() throws Exception {
        // When an APK has a minSdkVersion of 23 (in this case, overridden by the test) but only
        // has a v2 and v3 signature, the verify all signatures option should not cause the
        // verification to ignore the missing v1 signature.
        byte[] apkBytes = Resources.toByteArray(getClass(), "v2v3-rsa-2048-minSdk24.apk");

        ApkVerifier.Result result =
                new ApkVerifier.Builder(DataSources.asDataSource(ByteBuffer.wrap(apkBytes)))
                        .setMinCheckedPlatformVersion(AndroidSdkVersion.M)
                        .setVerifyAllSignatures(true)
                        .build()
                        .verify();

        assertVerificationFailure(result, Issue.JAR_SIG_NO_MANIFEST);
    }

    private ApkVerifier.Result verify(String apkFilenameInResources)
            throws IOException, ApkFormatException, NoSuchAlgorithmException {
        return verify(apkFilenameInResources, null, null);
    }

    private ApkVerifier.Result verifyForMinSdkVersion(
            String apkFilenameInResources, int minSdkVersion)
            throws IOException, ApkFormatException, NoSuchAlgorithmException {
        return verify(apkFilenameInResources, minSdkVersion, null);
    }

    private ApkVerifier.Result verifyForMaxSdkVersion(
            String apkFilenameInResources, int maxSdkVersion)
            throws IOException, ApkFormatException, NoSuchAlgorithmException {
        return verify(apkFilenameInResources, null, maxSdkVersion);
    }

    private ApkVerifier.Result verify(
            String apkFilenameInResources,
            Integer minSdkVersionOverride,
            Integer maxSdkVersionOverride)
            throws IOException, ApkFormatException, NoSuchAlgorithmException {
        byte[] apkBytes = Resources.toByteArray(getClass(), apkFilenameInResources);

        ApkVerifier.Builder builder =
                new ApkVerifier.Builder(DataSources.asDataSource(ByteBuffer.wrap(apkBytes)));
        if (minSdkVersionOverride != null) {
            builder.setMinCheckedPlatformVersion(minSdkVersionOverride);
        }
        if (maxSdkVersionOverride != null) {
            builder.setMaxCheckedPlatformVersion(maxSdkVersionOverride);
        }
        return builder.build().verify();
    }

    private ApkVerifier.Result verifyWithV4Signature(
            String apkFilenameInResources,
            String v4SignatureFile)
            throws IOException, ApkFormatException, NoSuchAlgorithmException, URISyntaxException {
        byte[] apkBytes = Resources.toByteArray(getClass(), apkFilenameInResources);

        ApkVerifier.Builder builder =
                new ApkVerifier.Builder(DataSources.asDataSource(ByteBuffer.wrap(apkBytes)));
        if (v4SignatureFile != null) {
            builder.setV4SignatureFile(
                    Resources.toFile(getClass(), v4SignatureFile, mTemporaryFolder));
        }
        return builder.build().verify();
    }

    private ApkVerifier.Result verifyWithV4SignatureFile(
            String apkFilenameInResources,
            File v4SignatureFile,
            Integer minSdkVersionOverride)
            throws IOException, ApkFormatException, NoSuchAlgorithmException {
        byte[] apkBytes = Resources.toByteArray(getClass(), apkFilenameInResources);
        ApkVerifier.Builder builder =
                new ApkVerifier.Builder(DataSources.asDataSource(ByteBuffer.wrap(apkBytes)))
                        .setV4SignatureFile(v4SignatureFile);
        if (minSdkVersionOverride != null) {
            builder.setMinCheckedPlatformVersion(minSdkVersionOverride);
        }
        return builder.build().verify();
    }

    private ApkVerifier.Result verifyWithV4SignatureFile(
            File apkFile, File v4SignatureFile, Integer minSdkVersionOverride)
            throws IOException, ApkFormatException, NoSuchAlgorithmException {
        ApkVerifier.Builder builder =
                new ApkVerifier.Builder(apkFile).setV4SignatureFile(v4SignatureFile);
        if (minSdkVersionOverride != null) {
            builder.setMinCheckedPlatformVersion(minSdkVersionOverride);
        }
        return builder.build().verify();
    }

    private File signMultiV31Apk(int r1MinSdk, int r2MinSdk) throws Exception {
        ApkSigner.SignerConfig originalSigner =
                Resources.getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage2 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig r1Signer =
                Resources.getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, r1MinSdk, lineage2);
        SigningCertificateLineage lineage3 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, Resources.LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig r2Signer =
                Resources.getDefaultSignerConfigFromResources(
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, r2MinSdk, lineage3);
        File signedApk = mTemporaryFolder.newFile();
        new ApkSigner.Builder(Arrays.asList(originalSigner, r1Signer, r2Signer))
                .setInputApk(
                        DataSources.asDataSource(
                                ByteBuffer.wrap(
                                        Resources.toByteArray(getClass(), "original.apk"))))
                .setOutputApk(signedApk)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(false)
                .build()
                .sign();
        return signedApk;
    }

    private File buildMultiV31IdsigFile(
            File apkFile,
            String defaultSignerResource,
            String v41SignerResource,
            String extV31SignerResource,
            int extMinSdk,
            int extMaxSdk)
            throws Exception {
        return buildMultiV31IdsigFile(
                apkFile,
                defaultSignerResource,
                v41SignerResource,
                extV31SignerResource,
                extMinSdk,
                extMaxSdk,
                /* extFlags= */ 0);
    }

    private File buildMultiV31IdsigFile(
            File apkFile,
            String defaultSignerResource,
            String v41SignerResource,
            String extV31SignerResource,
            int extMinSdk,
            int extMaxSdk,
            int extFlags)
            throws Exception {
        try (RandomAccessFile apkRaf = new RandomAccessFile(apkFile, "r")) {
            DataSource apkDs = DataSources.asDataSource(apkRaf);
            List<ApkSigningBlockUtils.SignerConfig> v4Configs =
                    defaultSignerResource != null
                            ? Collections.singletonList(
                                    buildApkSigningBlockSignerConfig(defaultSignerResource))
                            : Collections.emptyList();
            // Pass empty v41Configs to generateV4Signature and construct the V4.1 SigningInfoBlock
            // directly when v41SignerResource != null so multi-signer V3.1 verifier tests are
            // self-contained.
            V4SchemeSigner.SignerConfig baseConfig =
                    new V4SchemeSigner.SignerConfig(
                            v4Configs, Collections.emptyList(), Collections.emptyList());
            File baseIdsig = mTemporaryFolder.newFile();
            V4SchemeSigner.generateV4Signature(
                    RunnablesExecutor.SINGLE_THREADED, apkDs, baseConfig, baseIdsig, null);

            try (RandomAccessFile idsigRaf = new RandomAccessFile(baseIdsig, "r")) {
                DataSource idsigDs = DataSources.asDataSource(idsigRaf);
                Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
                V4Signature v4Sig = headerPair.getFirst();
                V4Signature.HashingInfo hashingInfo =
                        V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
                V4Signature.SigningInfos origInfos =
                        V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
                byte[] apkDigest = origInfos.signingInfo.apkDigest;
                if (v41SignerResource != null) {
                    V4Signature.SigningInfo v41Si =
                            signSingleV42Record(
                                    apkDs.size(), hashingInfo, apkDigest, v41SignerResource, null);
                    V4Signature.SigningInfoBlock v41Block =
                            new V4Signature.SigningInfoBlock(
                                    V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                                    v41Si.toByteArray());
                    v4Sig =
                            new V4Signature(
                                    v4Sig.version,
                                    v4Sig.hashingInfo,
                                    new V4Signature.SigningInfos(origInfos.signingInfo, v41Block)
                                            .toByteArray());
                }
                byte[] prefix =
                        V4ExtensionRegion.buildV1PrefixBytes(
                                V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                                extMinSdk,
                                extMaxSdk,
                                extFlags,
                                1);
                V4Signature.SigningInfo extRecord =
                        signSingleV42Record(
                                apkDs.size(),
                                hashingInfo,
                                apkDigest,
                                extV31SignerResource,
                                prefix);
                V4ExtensionRegion.EntryV1 v31Entry =
                        new V4ExtensionRegion.EntryV1(
                                V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                                extMinSdk,
                                extMaxSdk,
                                extFlags,
                                Collections.singletonList(extRecord));
                File outIdsig = mTemporaryFolder.newFile();
                try (FileOutputStream out = new FileOutputStream(outIdsig)) {
                    V4SchemeSigner.writeTreeElided(
                            v4Sig,
                            V4ExtensionRegion.serialize(Collections.singletonList(v31Entry)),
                            out);
                }
                return outIdsig;
            }
        }
    }

    private File generateV42IdsigFile(
            String apkResourceName,
            String defaultSignerResource,
            String v41SignerResource,
            String hybridClassicalResource,
            String hybridPqcResource,
            int hybridMinSdk,
            int hybridMaxSdk)
            throws Exception {
        if (apkResourceName.startsWith("v32-")
                || (hybridClassicalResource != null && hybridClassicalResource.startsWith("mldsa"))
                || (hybridPqcResource != null && hybridPqcResource.startsWith("mldsa"))) {
            enableMlDsaForTest();
        }
        byte[] apkBytes = Resources.toByteArray(getClass(), apkResourceName);
        DataSource apkDs = DataSources.asDataSource(ByteBuffer.wrap(apkBytes));
        List<ApkSigningBlockUtils.SignerConfig> v4Configs =
                defaultSignerResource != null
                        ? Collections.singletonList(
                                buildApkSigningBlockSignerConfig(defaultSignerResource))
                        : Collections.emptyList();
        List<ApkSigningBlockUtils.SignerConfig> v41Configs =
                v41SignerResource != null
                        ? Collections.singletonList(
                                buildApkSigningBlockSignerConfig(v41SignerResource))
                        : Collections.emptyList();
        List<V4SchemeSigner.ExtensionEntryConfig> extEntries = new ArrayList<>();
        if (hybridClassicalResource != null && hybridPqcResource != null) {
            extEntries.add(
                    new V4SchemeSigner.ExtensionEntryConfig(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            hybridMinSdk,
                            hybridMaxSdk,
                            Arrays.asList(
                                    buildApkSigningBlockSignerConfig(hybridClassicalResource),
                                    buildApkSigningBlockSignerConfig(hybridPqcResource))));
        }
        V4SchemeSigner.SignerConfig signerConfig =
                new V4SchemeSigner.SignerConfig(v4Configs, v41Configs, extEntries);
        File idsigFile = mTemporaryFolder.newFile();
        V4SchemeSigner.generateV4Signature(
                RunnablesExecutor.SINGLE_THREADED, apkDs, signerConfig, idsigFile, null);
        return idsigFile;
    }

    private File replaceDefaultV4Signer(
            File baseIdsigFile, long apkFileSize, String defaultSignerResource, byte[] apkDigest)
            throws Exception {
        File outIdsigFile = mTemporaryFolder.newFile();
        try (RandomAccessFile raf = new RandomAccessFile(baseIdsigFile, "r");
                FileOutputStream out = new FileOutputStream(outIdsigFile)) {
            DataSource ds = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(ds);
            V4Signature v4Sig = headerPair.getFirst();
            V4Signature.HashingInfo hashingInfo =
                    V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
            V4Signature.SigningInfos origInfos =
                    V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
            V4Signature.SigningInfo newDefaultSigner =
                    signSingleV42Record(
                            apkFileSize, hashingInfo, apkDigest, defaultSignerResource, null);
            V4Signature.SigningInfos updatedInfos =
                    new V4Signature.SigningInfos(newDefaultSigner, origInfos.signingInfoBlocks);
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(ds, headerPair.getSecond());
            V4SchemeSigner.writeTreeElided(
                    new V4Signature(v4Sig.version, v4Sig.hashingInfo, updatedInfos.toByteArray()),
                    V4ExtensionRegion.serialize(toEntryV1List(extResult.entries)),
                    out);
        }
        return outIdsigFile;
    }

    private static ApkSigningBlockUtils.SignerConfig buildApkSigningBlockSignerConfig(
            String resourcePrefix) throws Exception {
        PrivateKey privateKey =
                Resources.toPrivateKey(ApkSignerTest.class, resourcePrefix + ".pk8");
        List<X509Certificate> certs =
                Resources.toCertificateChain(ApkSignerTest.class, resourcePrefix + ".x509.pem");
        ApkSigningBlockUtils.SignerConfig config = new ApkSigningBlockUtils.SignerConfig();
        config.keyConfig = new KeyConfig.Jca(privateKey);
        config.certificates = certs;
        if (resourcePrefix.startsWith("mldsa")) {
            config.signatureAlgorithms =
                    Collections.singletonList(SignatureAlgorithm.ML_DSA);
        } else {
            config.signatureAlgorithms =
                    Collections.singletonList(SignatureAlgorithm.RSA_PKCS1_V1_5_WITH_SHA256);
        }
        return config;
    }

    private static List<V4ExtensionRegion.EntryV1> toEntryV1List(
            List<V4ExtensionRegion.Entry> entries) {
        List<V4ExtensionRegion.EntryV1> v1Entries = new ArrayList<>(entries.size());
        for (V4ExtensionRegion.Entry entry : entries) {
            v1Entries.add((V4ExtensionRegion.EntryV1) entry);
        }
        return v1Entries;
    }

    private static byte[] buildRawV42Entry(
            int entryVersion, int blockId, int minSdkVersion, int maxSdkVersion, byte[] body) {
        int payloadLen = V4ExtensionRegion.ENTRY_SELECTION_PREFIX_SIZE + body.length;
        ByteBuffer buf =
                ByteBuffer.allocate(4 + payloadLen).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        buf.putInt(payloadLen);
        buf.putInt(entryVersion);
        buf.putInt(blockId);
        buf.putInt(minSdkVersion);
        buf.putInt(maxSdkVersion);
        buf.putInt(0);
        buf.put(body);
        return buf.array();
    }

    private static byte[] wrapRawV42Region(byte[]... rawEntries) {
        int entriesLen = 0;
        for (byte[] entry : rawEntries) {
            entriesLen += entry.length;
        }
        ByteBuffer buf =
                ByteBuffer.allocate(entriesLen + V4ExtensionRegion.EXTENSION_TRAILER_SIZE)
                        .order(java.nio.ByteOrder.LITTLE_ENDIAN);
        for (byte[] entry : rawEntries) {
            buf.put(entry);
        }
        buf.putInt(entriesLen);
        buf.putLong(V4ExtensionRegion.EXTENSION_REGION_MAGIC);
        return buf.array();
    }

    private static V4ExtensionRegion.EntryV1 signV42Entry(
            long fileSize,
            V4Signature.HashingInfo hashingInfo,
            int blockId,
            int minSdkVersion,
            int maxSdkVersion,
            byte[] classicalDigest,
            byte[] pqcDigest,
            String classicalResource,
            String pqcResource)
            throws Exception {
        return signV42Entry(
                fileSize,
                hashingInfo,
                blockId,
                minSdkVersion,
                maxSdkVersion,
                /* flags= */ 0,
                classicalDigest,
                pqcDigest,
                classicalResource,
                pqcResource);
    }

    private static V4ExtensionRegion.EntryV1 signV42Entry(
            long fileSize,
            V4Signature.HashingInfo hashingInfo,
            int blockId,
            int minSdkVersion,
            int maxSdkVersion,
            int flags,
            byte[] classicalDigest,
            byte[] pqcDigest,
            String classicalResource,
            String pqcResource)
            throws Exception {
        byte[] prefix =
                V4ExtensionRegion.buildV1PrefixBytes(
                        blockId, minSdkVersion, maxSdkVersion, flags, 2);
        V4Signature.SigningInfo classicalRecord =
                signSingleV42Record(
                        fileSize, hashingInfo, classicalDigest, classicalResource, prefix);
        V4Signature.SigningInfo pqcRecord =
                signSingleV42Record(fileSize, hashingInfo, pqcDigest, pqcResource, prefix);
        return new V4ExtensionRegion.EntryV1(
                blockId,
                minSdkVersion,
                maxSdkVersion,
                flags,
                Arrays.asList(classicalRecord, pqcRecord));
    }

    private static V4Signature.SigningInfo signSingleV42Record(
            long fileSize,
            V4Signature.HashingInfo hashingInfo,
            byte[] apkDigest,
            String resourcePrefix,
            byte[] entryPrefix)
            throws Exception {
        ApkSigningBlockUtils.SignerConfig signerConfig =
                buildApkSigningBlockSignerConfig(resourcePrefix);
        X509Certificate cert = signerConfig.certificates.get(0);
        byte[] encodedCert = cert.getEncoded();
        byte[] encodedPubKey = ApkSigningBlockUtils.encodePublicKey(cert.getPublicKey());
        V4Signature.SigningInfo unsignedInfo =
                new V4Signature.SigningInfo(
                        apkDigest, encodedCert, new byte[0], encodedPubKey, -1, null);
        byte[] signedData =
                entryPrefix != null
                        ? V4Signature.getSignedDataV42(
                                fileSize, hashingInfo, unsignedInfo, entryPrefix)
                        : V4Signature.getSignedData(fileSize, hashingInfo, unsignedInfo);
        List<Pair<Integer, byte[]>> signatures =
                ApkSigningBlockUtils.generateSignaturesOverData(signerConfig, signedData);
        return new V4Signature.SigningInfo(
                apkDigest,
                encodedCert,
                new byte[0],
                encodedPubKey,
                signatures.get(0).getFirst(),
                signatures.get(0).getSecond());
    }

    private ApkVerifier.Result verifySourceStamp(String apkFilenameInResources) throws Exception {
        return verifySourceStamp(apkFilenameInResources, null, null, null);
    }

    private ApkVerifier.Result verifySourceStamp(String apkFilenameInResources,
            String expectedCertDigest) throws Exception {
        return verifySourceStamp(apkFilenameInResources, expectedCertDigest, null, null);
    }

    private ApkVerifier.Result verifySourceStamp(String apkFilenameInResources,
            Integer minSdkVersionOverride, Integer maxSdkVersionOverride) throws Exception {
        return verifySourceStamp(apkFilenameInResources, null, minSdkVersionOverride,
                maxSdkVersionOverride);
    }

    private ApkVerifier.Result verifySourceStamp(String apkFilenameInResources,
            String expectedCertDigest, Integer minSdkVersionOverride, Integer maxSdkVersionOverride)
            throws Exception {
        byte[] apkBytes = Resources.toByteArray(getClass(), apkFilenameInResources);
        ApkVerifier.Builder builder = new ApkVerifier.Builder(
                DataSources.asDataSource(ByteBuffer.wrap(apkBytes)));
        if (minSdkVersionOverride != null) {
            builder.setMinCheckedPlatformVersion(minSdkVersionOverride);
        }
        if (maxSdkVersionOverride != null) {
            builder.setMaxCheckedPlatformVersion(maxSdkVersionOverride);
        }
        return builder.build().verifySourceStamp(expectedCertDigest);
    }

    private void assertVerifiedForSdkRange(
            String apkFilenameInResources,
            Integer minSdkVersionOverride,
            Integer maxSdkVersionOverride)
            throws Exception {
        assertVerified(
                verify(apkFilenameInResources, minSdkVersionOverride, maxSdkVersionOverride),
                apkFilenameInResources);
    }

    static void assertVerificationFailure(ApkVerifier.Result result, Issue expectedIssue) {
        assertVerificationIssue(result, true, expectedIssue);
    }

    static void assertVerificationWarning(ApkVerifier.Result result, Issue expectedIssue) {
        assertVerificationIssue(result, false, expectedIssue);
    }

    /**
     * Asserts the provided {@code result} contains one of the {@code expectedIssues}; if {@code
     * verifyError} is set to {@code true} then the specified {@link Issue} will be expected as an
     * error, otherwise it will be expected as a warning.
     */
    private static void assertVerificationIssue(ApkVerifier.Result result, boolean verifyError,
            Issue... expectedIssues) {
        List<Issue> expectedIssuesList = expectedIssues != null
                ? Arrays.asList(expectedIssues) : Collections.emptyList();
        if (result.isVerified() && verifyError) {
            fail("APK verification succeeded instead of failing with " + expectedIssuesList);
            return;
        }

        StringBuilder msg = new StringBuilder();
        for (IssueWithParams issue : (verifyError ? result.getErrors() : result.getWarnings())) {
            if (expectedIssuesList.contains(issue.getIssue())) {
                return;
            }
            if (msg.length() > 0) {
                msg.append('\n');
            }
            msg.append(issue);
        }
        for (ApkVerifier.Result.V1SchemeSignerInfo signer : result.getV1SchemeSigners()) {
            String signerName = signer.getName();
            for (ApkVerifier.IssueWithParams issue : (verifyError ? signer.getErrors()
                    : signer.getWarnings())) {
                if (expectedIssuesList.contains(issue.getIssue())) {
                    return;
                }
                if (msg.length() > 0) {
                    msg.append('\n');
                }
                msg.append("JAR signer ")
                        .append(signerName)
                        .append(": ")
                        .append(issue.getIssue())
                        .append(" ")
                        .append(issue);
            }
        }
        for (ApkVerifier.Result.V2SchemeSignerInfo signer : result.getV2SchemeSigners()) {
            String signerName = "signer #" + (signer.getIndex() + 1);
            for (IssueWithParams issue : (verifyError ? signer.getErrors()
                    : signer.getWarnings())) {
                if (expectedIssuesList.contains(issue.getIssue())) {
                    return;
                }
                if (msg.length() > 0) {
                    msg.append('\n');
                }
                msg.append("APK Signature Scheme v2 signer ")
                        .append(signerName)
                        .append(": ")
                        .append(issue);
            }
        }
        for (ApkVerifier.Result.V3SchemeSignerInfo signer : result.getV3SchemeSigners()) {
            String signerName = "signer #" + (signer.getIndex() + 1);
            for (IssueWithParams issue : (verifyError ? signer.getErrors()
                    : signer.getWarnings())) {
                if (expectedIssuesList.contains(issue.getIssue())) {
                    return;
                }
                if (msg.length() > 0) {
                    msg.append('\n');
                }
                msg.append("APK Signature Scheme v3 signer ")
                        .append(signerName)
                        .append(": ")
                        .append(issue);
            }
        }
        for (ApkVerifier.Result.V3SchemeSignerInfo signer : result.getV31SchemeSigners()) {
            String signerName = "signer #" + (signer.getIndex() + 1);
            for (IssueWithParams issue : (verifyError ? signer.getErrors()
                    : signer.getWarnings())) {
                if (expectedIssuesList.contains(issue.getIssue())) {
                    return;
                }
                if (msg.length() > 0) {
                    msg.append('\n');
                }
                msg.append("APK Signature Scheme v3.1 signer ")
                        .append(signerName)
                        .append(": ")
                        .append(issue);
            }
        }
        ApkVerifier.Result.V32SchemeSignerInfo v32Signer = result.getV32SchemeSigner();
        if (v32Signer != null) {
            for (ApkVerifier.Result.V3SchemeSignerInfo signer :
                    Arrays.asList(
                            v32Signer.getClassicalSignerInfo(), v32Signer.getPqcSignerInfo())) {
                if (signer == null) {
                    continue;
                }
                for (IssueWithParams issue :
                        (verifyError ? signer.getErrors() : signer.getWarnings())) {
                    if (expectedIssuesList.contains(issue.getIssue())) {
                        return;
                    }
                    if (msg.length() > 0) {
                        msg.append('\n');
                    }
                    msg.append("APK Signature Scheme v3.2 signer: ").append(issue);
                }
            }
        }
        for (ApkVerifier.Result.V4SchemeSignerInfo signer : result.getV4SchemeSigners()) {
            String signerName = "signer #" + (signer.getIndex() + 1);
            for (IssueWithParams issue : (verifyError ? signer.getErrors()
                    : signer.getWarnings())) {
                if (expectedIssuesList.contains(issue.getIssue())) {
                    return;
                }
                if (msg.length() > 0) {
                    msg.append('\n');
                }
                msg.append("APK Signature Scheme v4 signer ")
                        .append(signerName)
                        .append(": ")
                        .append(issue);
            }
        }
        for (ApkVerifier.Result.V42EntryInfo entry : result.getV42Entries()) {
            for (ApkVerifier.Result.V4SchemeSignerInfo signer : entry.getSigners()) {
                String signerName = "signer #" + (signer.getIndex() + 1);
                for (IssueWithParams issue : (verifyError ? signer.getErrors()
                        : signer.getWarnings())) {
                    if (expectedIssuesList.contains(issue.getIssue())) {
                        return;
                    }
                    if (msg.length() > 0) {
                        msg.append('\n');
                    }
                    msg.append("APK Signature Scheme v4.2 signer ")
                            .append(signerName)
                            .append(": ")
                            .append(issue);
                }
            }
        }
        if ((expectedIssuesList.isEmpty() || expectedIssues[0] == null) && msg.length() == 0) {
            return;
        }

        fail(
                "APK failed verification for the wrong reason"
                        + ". Expected: "
                        + expectedIssuesList
                        + ", actual: "
                        + msg);
    }

    private static void assertSourceStampVerificationFailure(
            ApkVerifier.Result result, Issue expectedIssue) {
        if (result.isSourceStampVerified()) {
            fail(
                    "APK source stamp verification succeeded instead of failing with "
                            + expectedIssue);
            return;
        }

        StringBuilder msg = new StringBuilder();
        List<IssueWithParams> resultIssueWithParams =
                Stream.of(result.getErrors(), result.getWarnings())
                        .filter(Objects::nonNull)
                        .flatMap(Collection::stream)
                        .collect(Collectors.toList());
        for (IssueWithParams issue : resultIssueWithParams) {
            if (expectedIssue.equals(issue.getIssue())) {
                return;
            }
            if (msg.length() > 0) {
                msg.append('\n');
            }
            msg.append(issue);
        }

        ApkVerifier.Result.SourceStampInfo signer = result.getSourceStampInfo();
        if (signer != null) {
            List<IssueWithParams> sourceStampIssueWithParams =
                    Stream.of(signer.getErrors(), signer.getWarnings())
                            .filter(Objects::nonNull)
                            .flatMap(Collection::stream)
                            .collect(Collectors.toList());
            for (IssueWithParams issue : sourceStampIssueWithParams) {
                if (expectedIssue.equals(issue.getIssue())) {
                    return;
                }
                if (msg.length() > 0) {
                    msg.append('\n');
                }
                msg.append("APK SourceStamp signer").append(": ").append(issue);
            }
        }

        fail(
                "APK source stamp failed verification for the wrong reason"
                        + ". Expected: "
                        + expectedIssue
                        + ", actual: "
                        + msg);
    }

    private static void assertSourceStampVerificationStatus(ApkVerifier.Result result,
            SourceStampVerificationStatus verificationStatus) throws Exception {
        assertEquals(verificationStatus,
                result.getSourceStampInfo().getSourceStampVerificationStatus());
    }

    private void assertVerificationFailure(
            String apkFilenameInResources, ApkVerifier.Issue expectedIssue) throws Exception {
        assertVerificationFailure(verify(apkFilenameInResources), expectedIssue);
    }

    private void assertVerifiedForEach(String apkFilenamePatternInResources, String[] args)
            throws Exception {
        assertVerifiedForEach(apkFilenamePatternInResources, args, null, null);
    }

    private void assertVerifiedForEach(
            String apkFilenamePatternInResources,
            String[] args,
            Integer minSdkVersionOverride,
            Integer maxSdkVersionOverride)
            throws Exception {
        for (String arg : args) {
            String apkFilenameInResources =
                    String.format(Locale.US, apkFilenamePatternInResources, arg);
            assertVerifiedForSdkRange(apkFilenameInResources, minSdkVersionOverride, maxSdkVersionOverride);
        }
    }

    private void assertVerifiedForEachForMinSdkVersion(
            String apkFilenameInResources, String[] args, int minSdkVersion) throws Exception {
        assertVerifiedForEach(apkFilenameInResources, args, minSdkVersion, null);
    }

    private static byte[] sha256(byte[] msg) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(msg);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("Failed to create SHA-256 MessageDigest", e);
        }
    }

    private static void assumeThatRsaPssAvailable() {
        Assume.assumeTrue(Security.getProviders("Signature.SHA256withRSA/PSS") != null);
    }
}
