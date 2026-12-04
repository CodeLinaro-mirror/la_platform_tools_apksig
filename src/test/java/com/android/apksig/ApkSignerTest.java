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
import static com.android.apksig.ApkSigTestUtils.assertResultContainsV32SignersTargetingSdkVersion;
import static com.android.apksig.ApkSigTestUtils.assertVerified;
import static com.android.apksig.ApkSigTestUtils.getAllSubjectNamesFrom;
import static com.android.apksig.ApkVerifier.Result.V3SchemeSignerInfo;
import static com.android.apksig.ApkVerifierTest.assertVerificationWarning;
import static com.android.apksig.SigningCertificateLineage.SignerCapabilities;
import static com.android.apksig.SigningCertificateLineageTest.assertLineageContainsExpectedSigners;
import static com.android.apksig.SigningCertificateLineageTest.assertLineageContainsExpectedSignersWithCapabilities;
import static com.android.apksig.apk.ApkUtils.SOURCE_STAMP_CERTIFICATE_HASH_ZIP_ENTRY_NAME;
import static com.android.apksig.apk.ApkUtils.findZipSections;
import static com.android.apksig.internal.util.Resources.EC_P256_2_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.EC_P256_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.FIRST_AND_SECOND_RSA_2048_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.FIRST_RSA_2048_SIGNER_CERT_WITH_NEGATIVE_MODULUS;
import static com.android.apksig.internal.util.Resources.FIRST_RSA_2048_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.FIRST_RSA_4096_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.LINEAGE_EC_P256_2_SIGNERS_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.LINEAGE_RSA_2048_2_SIGNERS_2_3_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.LINEAGE_RSA_2048_3_SIGNERS_1_NO_CAPS_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.LINEAGE_RSA_2048_TO_RSA_4096_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.LINEAGE_RSA_ML_DSA_2_SIGNERS_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.LINEAGE_RSA_RSA_ML_DSA_RSA_3_SIGNERS_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.ML_DSA_87_CONSCRYPT_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.SECOND_RSA_2048_SIGNER_RESOURCE_NAME;
// BEGIN-AOSP
import static com.android.apksig.internal.util.Resources.TEST_GCP_KEY_RING;
// END-AOSP
import static com.android.apksig.internal.util.Resources.THIRD_RSA_2048_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.getDefaultSignerConfigFromResources;
import static com.android.apksig.internal.util.Resources.getDeterministicDsaSignerConfigFromResources;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeNoException;
import static org.junit.Assume.assumeTrue;

import com.android.apksig.ApkVerifier.Issue;
import com.android.apksig.apk.ApkFormatException;
import com.android.apksig.apk.ApkUtils;
import com.android.apksig.internal.apk.ApkSigningBlockUtils;
import com.android.apksig.internal.apk.ContentDigestAlgorithm;
import com.android.apksig.internal.apk.SignatureAlgorithm;
import com.android.apksig.internal.apk.SignatureInfo;
import com.android.apksig.internal.apk.stamp.SourceStampConstants;
import com.android.apksig.internal.apk.v1.V1SchemeVerifier;
import com.android.apksig.internal.apk.v2.V2SchemeConstants;
import com.android.apksig.internal.apk.v3.V3SchemeConstants;
import com.android.apksig.internal.apk.v4.V4ExtensionRegion;
import com.android.apksig.internal.apk.v4.V4SchemeSigner;
import com.android.apksig.internal.apk.v4.V4Signature;
import com.android.apksig.internal.asn1.Asn1BerParser;
import com.android.apksig.internal.util.AndroidSdkVersion;
import com.android.apksig.internal.util.Pair;
import com.android.apksig.internal.util.Resources;
import com.android.apksig.internal.x509.RSAPublicKey;
import com.android.apksig.internal.x509.SubjectPublicKeyInfo;
import com.android.apksig.internal.zip.CentralDirectoryRecord;
import com.android.apksig.internal.zip.LocalFileRecord;
// BEGIN-AOSP
import com.android.apksig.kms.aws.AwsSignerConfigGenerator;
import com.android.apksig.kms.aws.KeyAliasClient;
import com.android.apksig.kms.gcp.GcpSignerConfigGenerator;
import com.android.apksig.kms.gcp.KeyRingClient;
// END-AOSP
import com.android.apksig.util.DataSource;
import com.android.apksig.util.DataSources;
import com.android.apksig.util.RunnablesExecutor;
import com.android.apksig.zip.ZipFormatException;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.Ignore;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

@RunWith(JUnit4.class)
public class ApkSignerTest {

    /**
     * Whether to preserve, as files, outputs of failed tests. This is useful for investigating test
     * failures.
     */
    private static final boolean KEEP_FAILING_OUTPUT_AS_FILES = false;

    private static final SignerCapabilities DEFAULT_CAPABILITIES =
            new SignerCapabilities.Builder().build();
    private static final SignerCapabilities NO_CAPABILITIES = new SignerCapabilities.Builder(
            0).build();

    // These are the ID and value of an extra signature block within the APK signing block that
    // can be preserved through the setOtherSignersSignaturesPreserved API.
    private final int EXTRA_BLOCK_ID = 0x7e57c0de;
    private final byte[] EXTRA_BLOCK_VALUE = {0, 1, 2, 3, 4, 5, 6, 7};

    @Rule
    public TemporaryFolder mTemporaryFolder = new TemporaryFolder();

    public static void main(String[] params) throws Exception {
        File outDir = (params.length > 0) ? new File(params[0]) : new File(".");
        generateGoldenFiles(outDir);
    }

    private static void generateGoldenFiles(File outDir) throws Exception {
        System.out.println(
                "Generating golden files "
                        + ApkSignerTest.class.getSimpleName()
                        + " into "
                        + outDir);
        if (!outDir.exists()) {
            if (!outDir.mkdirs()) {
                throw new IOException("Failed to create directory: " + outDir);
            }
        }
        List<ApkSigner.SignerConfig> rsa2048SignerConfig =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        rsa2048SignerConfig.get(0),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        signGolden(
                "golden-unaligned-in.apk",
                new File(outDir, "golden-unaligned-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig));
        signGolden(
                "golden-legacy-aligned-in.apk",
                new File(outDir, "golden-legacy-aligned-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig));
        signGolden(
                "golden-aligned-in.apk",
                new File(outDir, "golden-aligned-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig));

        signGolden(
                "golden-unaligned-in.apk",
                new File(outDir, "golden-unaligned-v1-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false));
        signGolden(
                "golden-legacy-aligned-in.apk",
                new File(outDir, "golden-legacy-aligned-v1-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false));
        signGolden(
                "golden-aligned-in.apk",
                new File(outDir, "golden-aligned-v1-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false));

        signGolden(
                "golden-unaligned-in.apk",
                new File(outDir, "golden-unaligned-v2-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false));
        signGolden(
                "golden-legacy-aligned-in.apk",
                new File(outDir, "golden-legacy-aligned-v2-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false));
        signGolden(
                "golden-aligned-in.apk",
                new File(outDir, "golden-aligned-v2-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false));

        signGolden(
                "golden-unaligned-in.apk",
                new File(outDir, "golden-unaligned-v3-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true));
        signGolden(
                "golden-legacy-aligned-in.apk",
                new File(outDir, "golden-legacy-aligned-v3-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true));
        signGolden(
                "golden-aligned-in.apk",
                new File(outDir, "golden-aligned-v3-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true));

        signGolden(
                "golden-unaligned-in.apk",
                new File(outDir, "golden-unaligned-v3-lineage-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));

        signGolden(
                "golden-legacy-aligned-in.apk",
                new File(outDir, "golden-legacy-aligned-v3-lineage-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));
        signGolden(
                "golden-aligned-in.apk",
                new File(outDir, "golden-aligned-v3-lineage-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));

        signGolden(
                "golden-unaligned-in.apk",
                new File(outDir, "golden-unaligned-v1v2-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false));
        signGolden(
                "golden-legacy-aligned-in.apk",
                new File(outDir, "golden-legacy-aligned-v1v2-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false));
        signGolden(
                "golden-aligned-in.apk",
                new File(outDir, "golden-aligned-v1v2-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false));

        signGolden(
                "golden-unaligned-in.apk",
                new File(outDir, "golden-unaligned-v2v3-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true));
        signGolden(
                "golden-legacy-aligned-in.apk",
                new File(outDir, "golden-legacy-aligned-v2v3-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true));
        signGolden(
                "golden-aligned-in.apk",
                new File(outDir, "golden-aligned-v2v3-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true));
        signGolden(
                "golden-unaligned-in.apk",
                new File(outDir, "golden-unaligned-v2v3-lineage-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));
        signGolden(
                "golden-legacy-aligned-in.apk",
                new File(outDir, "golden-legacy-aligned-v2v3-lineage-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));
        signGolden(
                "golden-aligned-in.apk",
                new File(outDir, "golden-aligned-v2v3-lineage-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));

        signGolden(
                "golden-unaligned-in.apk",
                new File(outDir, "golden-unaligned-v1v2v3-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true));
        signGolden(
                "golden-legacy-aligned-in.apk",
                new File(outDir, "golden-legacy-aligned-v1v2v3-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true));
        signGolden(
                "golden-aligned-in.apk",
                new File(outDir, "golden-aligned-v1v2v3-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true));
        signGolden(
                "golden-unaligned-in.apk",
                new File(outDir, "golden-unaligned-v1v2v3-lineage-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));
        signGolden(
                "golden-legacy-aligned-in.apk",
                new File(outDir, "golden-legacy-aligned-v1v2v3-lineage-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));
        signGolden(
                "golden-aligned-in.apk",
                new File(outDir, "golden-aligned-v1v2v3-lineage-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));

        signGolden(
                "original.apk",
                new File(outDir, "golden-rsa-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig));
        signGolden(
                "original.apk",
                new File(outDir, "golden-rsa-minSdkVersion-1-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig).setMinSdkVersion(1));
        signGolden(
                "original.apk",
                new File(outDir, "golden-rsa-minSdkVersion-18-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig).setMinSdkVersion(18));
        signGolden(
                "original.apk",
                new File(outDir, "golden-rsa-minSdkVersion-24-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig).setMinSdkVersion(24));
        signGolden(
                "original.apk",
                new File(outDir, "golden-rsa-verity-out.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setVerityEnabled(true));
        signGolden(
                "original.apk",
                new File(outDir, "golden-file-size-aligned.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setAlignFileSize(true));
        signGolden(
                "pinsapp-unsigned.apk",
                new File(outDir, "golden-pinsapp-signed.apk"),
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setVerityEnabled(true));
    }

    private static void signGolden(
            String inResourceName, File outFile, ApkSigner.Builder apkSignerBuilder)
            throws Exception {
        DataSource in =
                DataSources.asDataSource(
                        ByteBuffer.wrap(Resources.toByteArray(ApkSigner.class, inResourceName)));
        apkSignerBuilder.setInputApk(in).setOutputApk(outFile);

        File outFileIdSig = new File(outFile.getCanonicalPath() + ".idsig");
        apkSignerBuilder.setV4SignatureOutputFile(outFileIdSig);
        apkSignerBuilder.setV4ErrorReportingEnabled(true);

        apkSignerBuilder.build().sign();
    }

    @Test
    public void testAlignmentPreserved_Golden() throws Exception {
        // Regression tests for preserving (mis)alignment of ZIP Local File Header data
        // NOTE: Expected output files can be re-generated by running the "main" method.

        List<ApkSigner.SignerConfig> rsa2048SignerConfig =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        rsa2048SignerConfig.get(0),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        getClass(), LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        // Uncompressed entries in this input file are not aligned -- the file was created using
        // the jar utility. temp4.txt entry was then manually added into the archive. This entry's
        // ZIP Local File Header "extra" field declares that the entry's data must be aligned to
        // 4 kB boundary, but the data isn't actually aligned in the file.
        assertGolden(
                "golden-unaligned-in.apk",
                "golden-unaligned-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-unaligned-in.apk",
                "golden-unaligned-v1-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-unaligned-in.apk",
                "golden-unaligned-v2-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-unaligned-in.apk",
                "golden-unaligned-v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-unaligned-in.apk",
                "golden-unaligned-v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-unaligned-in.apk",
                "golden-unaligned-v1v2-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-unaligned-in.apk",
                "golden-unaligned-v2v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-unaligned-in.apk",
                "golden-unaligned-v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-unaligned-in.apk",
                "golden-unaligned-v1v2v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-unaligned-in.apk",
                "golden-unaligned-v1v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));

        // Uncompressed entries in this input file are aligned by zero-padding the "extra" field, as
        // performed by zipalign at the time of writing. This padding technique produces ZIP
        // archives whose "extra" field are not compliant with APPNOTE.TXT. Hence, this technique
        // was deprecated.
        assertGolden(
                "golden-legacy-aligned-in.apk",
                "golden-legacy-aligned-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setLibraryPageAlignmentBytes(4096)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-legacy-aligned-in.apk",
                "golden-legacy-aligned-v1-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false)
                        .setLibraryPageAlignmentBytes(4096)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-legacy-aligned-in.apk",
                "golden-legacy-aligned-v2-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setLibraryPageAlignmentBytes(4096)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-legacy-aligned-in.apk",
                "golden-legacy-aligned-v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setLibraryPageAlignmentBytes(4096)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-legacy-aligned-in.apk",
                "golden-legacy-aligned-v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setLibraryPageAlignmentBytes(4096)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-legacy-aligned-in.apk",
                "golden-legacy-aligned-v1v2-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setLibraryPageAlignmentBytes(4096)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-legacy-aligned-in.apk",
                "golden-legacy-aligned-v2v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setLibraryPageAlignmentBytes(4096)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-legacy-aligned-in.apk",
                "golden-legacy-aligned-v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setLibraryPageAlignmentBytes(4096)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-legacy-aligned-in.apk",
                "golden-legacy-aligned-v1v2v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setLibraryPageAlignmentBytes(4096)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-legacy-aligned-in.apk",
                "golden-legacy-aligned-v1v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setLibraryPageAlignmentBytes(4096)
                        .setAlignmentPreserved(true));

        // Uncompressed entries in this input file are aligned by padding the "extra" field, as
        // generated by signapk and apksigner. This padding technique produces "extra" fields which
        // are compliant with APPNOTE.TXT.
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v2-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1v2-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v2v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1v2v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));
    }

    // BEGIN-AOSP
    @Test
    public void testAws_Golden() throws Exception {
        try (KeyAliasClient client = new KeyAliasClient()) {
            client.listKeyAliases();
        } catch (Exception e) {
            assumeNoException("Test cannot run without access to test data in AWS", e);
        }
        final List<ApkSigner.SignerConfig> rsa2048SignerConfig =
                Collections.singletonList(
                        AwsSignerConfigGenerator.getSignerConfigFromResources(
                                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, false));

        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig).setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v2-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1v2-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v2v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1v2v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setAlignmentPreserved(true));

        // In the first set of lineage tests, the lineage starts with an AWS KMS key config, and
        // then
        // rotates to JCA.
        final List<ApkSigner.SignerConfig> rsa2048SignerConfigWithAwsAtStartOfLineage =
                Arrays.asList(
                        rsa2048SignerConfig.get(0),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        final SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        getClass(), LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithAwsAtStartOfLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithAwsAtStartOfLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithAwsAtStartOfLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));

        // In the this set of lineage tests, the lineage starts with a local JCA key config, and
        // then rotates to AWS KMS.
        final List<ApkSigner.SignerConfig> rsa2048SignerConfigWithAwsAtEndOfLineage =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        AwsSignerConfigGenerator.getSignerConfigFromResources(
                                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false));

        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithAwsAtEndOfLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));

        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithAwsAtEndOfLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));

        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithAwsAtEndOfLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));
    }
    // END-AOSP

    // BEGIN-AOSP
    @Test
    public void testGcp_Golden() throws Exception {
        try (KeyRingClient keyRingClient = new KeyRingClient(TEST_GCP_KEY_RING)) {
            keyRingClient.getKeyRing();
        } catch (Exception e) {
            assumeNoException("Test cannot run without access to test data in GCP", e);
        }
        final List<ApkSigner.SignerConfig> rsa2048SignerConfig =
                Collections.singletonList(
                        GcpSignerConfigGenerator.getSignerConfigFromResources(
                                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, false));

        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig).setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v2-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1v2-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v2v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1v2v3-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setAlignmentPreserved(true));

        // In the first set of lineage tests, the lineage starts with a GCP KMS key config, and then
        // rotates to JCA.
        final List<ApkSigner.SignerConfig> rsa2048SignerConfigWithGcpAtStartOfLineage =
                Arrays.asList(
                        rsa2048SignerConfig.get(0),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        final SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        getClass(), LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithGcpAtStartOfLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithGcpAtStartOfLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));
        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithGcpAtStartOfLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));

        // In the this set of lineage tests, the lineage starts with a local JCA key config, and
        // then rotates to GCP KMS.
        final List<ApkSigner.SignerConfig> rsa2048SignerConfigWithGcpAtEndOfLineage =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        GcpSignerConfigGenerator.getSignerConfigFromResources(
                                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false));

        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithGcpAtEndOfLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));

        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithGcpAtEndOfLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));

        assertGolden(
                "golden-aligned-in.apk",
                "golden-aligned-v1v2v3-lineage-out.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithGcpAtEndOfLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage)
                        .setAlignmentPreserved(true));
    }
    // END-AOSP

    @Test
    public void testMinSdkVersion_Golden() throws Exception {
        // Regression tests for minSdkVersion-based signature/digest algorithm selection
        // NOTE: Expected output files can be re-generated by running the "main" method.

        List<ApkSigner.SignerConfig> rsaSignerConfig =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        assertGolden(
                "original.apk",
                "golden-rsa-out.apk",
                new ApkSigner.Builder(rsaSignerConfig).setAlignmentPreserved(true));
        assertGolden(
                "original.apk",
                "golden-rsa-minSdkVersion-1-out.apk",
                new ApkSigner.Builder(rsaSignerConfig)
                        .setMinSdkVersion(1)
                        .setAlignmentPreserved(true));
        assertGolden(
                "original.apk",
                "golden-rsa-minSdkVersion-18-out.apk",
                new ApkSigner.Builder(rsaSignerConfig)
                        .setMinSdkVersion(18)
                        .setAlignmentPreserved(true));
        assertGolden(
                "original.apk",
                "golden-rsa-minSdkVersion-24-out.apk",
                new ApkSigner.Builder(rsaSignerConfig).setMinSdkVersion(24)
                        .setAlignmentPreserved(true));

        // TODO: Add tests for DSA and ECDSA. This is non-trivial because the default
        // implementations of these signature algorithms are non-deterministic which means output
        // files always differ from golden files.
    }

    @Test
    public void testVerityEnabled_Golden() throws Exception {
        List<ApkSigner.SignerConfig> rsaSignerConfig =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));

        assertGolden(
                "original.apk",
                "golden-rsa-verity-out.apk",
                new ApkSigner.Builder(rsaSignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setVerityEnabled(true)
                        .setAlignmentPreserved(true));
    }

    @Test
    public void testAlignFileSize_Golden() throws Exception {
        List<ApkSigner.SignerConfig> rsaSignerConfig =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        String goldenOutput = "golden-file-size-aligned.apk";
        assertGolden(
                "original.apk",
                goldenOutput,
                new ApkSigner.Builder(rsaSignerConfig)
                        .setAlignFileSize(true)
                        .setAlignmentPreserved(true));
        assertTrue(Resources.toByteArray(getClass(), goldenOutput).length % 4096 == 0);
    }

    @Test
    public void testRsaSignedVerifies() throws Exception {
        List<ApkSigner.SignerConfig> signers =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        String in = "original.apk";

        // Sign so that the APK is guaranteed to verify on API Level 1+
        File out = sign(in, new ApkSigner.Builder(signers).setMinSdkVersion(1));
        assertVerified(verifyForMinSdkVersion(out, 1));

        // Sign so that the APK is guaranteed to verify on API Level 18+
        out = sign(in, new ApkSigner.Builder(signers).setMinSdkVersion(18));
        assertVerified(verifyForMinSdkVersion(out, 18));
        // Does not verify on API Level 17 because RSA with SHA-256 not supported
        assertVerificationFailure(
                verifyForMinSdkVersion(out, 17), Issue.JAR_SIG_UNSUPPORTED_SIG_ALG);
    }

    @Test
    public void testDsaSignedVerifies() throws Exception {
        List<ApkSigner.SignerConfig> signers =
                Collections.singletonList(getDefaultSignerConfigFromResources("dsa-1024"));
        String in = "original.apk";

        // Sign so that the APK is guaranteed to verify on API Level 1+
        File out = sign(in, new ApkSigner.Builder(signers).setMinSdkVersion(1));
        assertVerified(verifyForMinSdkVersion(out, 1));

        // Sign so that the APK is guaranteed to verify on API Level 21+
        out = sign(in, new ApkSigner.Builder(signers).setMinSdkVersion(21));
        assertVerified(verifyForMinSdkVersion(out, 21));
        // Does not verify on API Level 20 because DSA with SHA-256 not supported
        assertVerificationFailure(
                verifyForMinSdkVersion(out, 20), Issue.JAR_SIG_UNSUPPORTED_SIG_ALG);
    }

    @Test
    public void testDeterministicDsaSignedVerifies() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        try {
            // TODO(b/319494004) see if external/bouncycastle can support this algorithm
            assumeSHA1withDetDSAIsSupported();
            List<ApkSigner.SignerConfig> signers =
                    Collections.singletonList(
                            getDeterministicDsaSignerConfigFromResources("dsa-2048"));
            String in = "original.apk";

            // Sign so that the APK is guaranteed to verify on API Level 1+
            File out = sign(in, new ApkSigner.Builder(signers).setMinSdkVersion(1));
            assertVerified(verifyForMinSdkVersion(out, 1));

            // Sign so that the APK is guaranteed to verify on API Level 21+
            out = sign(in, new ApkSigner.Builder(signers).setMinSdkVersion(21));
            assertVerified(verifyForMinSdkVersion(out, 21));
            // Does not verify on API Level 20 because DSA with SHA-256 not supported
            assertVerificationFailure(
                    verifyForMinSdkVersion(out, 20), Issue.JAR_SIG_UNSUPPORTED_SIG_ALG);
        } finally {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
        }
    }

    @Test
    public void testDeterministicDsaSigningIsDeterministic() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        try {
            // TODO(b/319494004) see if external/bouncycastle can support this algorithm
            assumeSHA1withDetDSAIsSupported();
            List<ApkSigner.SignerConfig> signers =
                    Collections.singletonList(
                            getDeterministicDsaSignerConfigFromResources("dsa-2048"));
            String in = "original.apk";

            ApkSigner.Builder apkSignerBuilder = new ApkSigner.Builder(signers).setMinSdkVersion(1);
            File first = sign(in, apkSignerBuilder);
            File second = sign(in, apkSignerBuilder);

            assertFileContentsEqual(first, second);
        } finally {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
        }
    }

    private void assumeSHA1withDetDSAIsSupported() {
        try {
            Signature.getInstance("SHA1withDetDSA");
        } catch (NoSuchAlgorithmException e) {
            assumeNoException(
                    "We should be running with a provider that supports SHA1withDetDSA",
                    e);
        }
    }

    @Test
    public void testEcSignedVerifies() throws Exception {
        List<ApkSigner.SignerConfig> signers =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(EC_P256_SIGNER_RESOURCE_NAME));
        String in = "original.apk";

        // NOTE: EC APK signatures are not supported prior to API Level 18
        // Sign so that the APK is guaranteed to verify on API Level 18+
        File out = sign(in, new ApkSigner.Builder(signers).setMinSdkVersion(18));
        assertVerified(verifyForMinSdkVersion(out, 18));
        // Does not verify on API Level 17 because EC not supported
        assertVerificationFailure(
                verifyForMinSdkVersion(out, 17), Issue.JAR_SIG_UNSUPPORTED_SIG_ALG);
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void testMlDsaSignedVerifies() throws Exception {
        // TODO(b/462818872): Switch to the Bouncy Castle provider when the tree is updated with
        // a new version that supports ML-DSA.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            String[] signerResources =
                    new String[] {ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                            ML_DSA_87_CONSCRYPT_SIGNER_RESOURCE_NAME};
            for (String signerResource : signerResources) {
                List<ApkSigner.SignerConfig> mlDsaSignerConfig =
                        Collections.singletonList(
                                getDefaultSignerConfigFromResources(signerResource));

                // First verify the single signer works by default; this should disable V1 signing
                // since jar signing does not support PQC signature algorithms.
                // TODO(b/462803851): Reenable V4 once the platform supports the size increase
                // for V4 signature artifacts.
                File out =
                        sign(
                                "original-minSdk36.apk",
                                new ApkSigner.Builder(mlDsaSignerConfig)
                                        .setV4SigningEnabled(false)
                                        .setMinSdkVersion(AndroidSdkVersion.C));
                assertVerified(verifyForMinSdkVersion(out, AndroidSdkVersion.C));

                // Verify that signing works when only V2 is specified; since a minSdkVersion of
                // the target for PQC will never verify the V2 scheme, this test is intended to
                // verify for any products that can only support V2.
                out =
                        sign(
                                "original-minSdk36.apk",
                                new ApkSigner.Builder(mlDsaSignerConfig)
                                        .setV1SigningEnabled(false)
                                        .setV2SigningEnabled(true)
                                        .setV3SigningEnabled(false)
                                        .setV4SigningEnabled(false)
                                        .setMinSdkVersion(AndroidSdkVersion.C));
                assertVerified(verifyForMinSdkVersion(out, AndroidSdkVersion.C));
            }
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void testRotationToMlDsaTargetsReleaseWithMlDsaSupport() throws Exception {
        // TODO(b/462818872): Switch to the Bouncy Castle provider when the tree is updated with
        // a new version that supports ML-DSA.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkSigner.SignerConfig firstSigner =
                    getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
            ApkSigner.SignerConfig secondSigner =
                    getDefaultSignerConfigFromResources(ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            SigningCertificateLineage lineage = Resources.toSigningCertificateLineage(getClass(),
                    "rsa-mldsa-lineage-2-signers");
            List<ApkSigner.SignerConfig> signers = Arrays.asList(firstSigner, secondSigner);

            File signedApk = sign(
                    "original.apk",
                    new ApkSigner.Builder(signers)
                            .setV1SigningEnabled(true)
                            .setV2SigningEnabled(true)
                            .setV3SigningEnabled(true)
                            .setV4SigningEnabled(false)
                            .setSigningCertificateLineage(lineage));

            ApkVerifier.Result result = verify(signedApk, null);
            assertVerified(result);
            assertResultContainsSigners(result, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            assertV31SignerTargetsMinApiLevel(result, ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                    AndroidSdkVersion.C);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void testRotationWithMlDsaInLineageTargetsReleaseWithMlDsaSupport() throws Exception {
        // TODO(b/462818872): Switch to the Bouncy Castle provider when the tree is updated with
        // a new version that supports ML-DSA.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            // Once a PQC signer is in the lineage, any signing config with the updated lineage
            // can only target a minimum of the first release that added support, even if the signer
            // was reverted to a classical signer. This test verifies that a lineage that has an
            // ML-DSA signer in the history still targets the first release that included ML-DSA
            // support even though the current signer is a classical signer.
            ApkSigner.SignerConfig firstSigner =
                    getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
            ApkSigner.SignerConfig fourthSigner =
                    getDefaultSignerConfigFromResources(THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
            SigningCertificateLineage lineage = Resources.toSigningCertificateLineage(getClass(),
                    "rsa-rsa-mldsa-rsa-lineage-4-signers");
            List<ApkSigner.SignerConfig> signers = Arrays.asList(firstSigner, fourthSigner);

            File signedApk = sign(
                    "original.apk",
                    new ApkSigner.Builder(signers)
                            .setV1SigningEnabled(true)
                            .setV2SigningEnabled(true)
                            .setV3SigningEnabled(true)
                            .setV4SigningEnabled(false)
                            .setSigningCertificateLineage(lineage));

            ApkVerifier.Result result = verify(signedApk, null);
            assertVerified(result);
            assertResultContainsSigners(result, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                    THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
            assertV31SignerTargetsMinApiLevel(result, THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                    AndroidSdkVersion.C);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void testRotationWithMlDsaAndRsaRotatedSignerTargetsMinRotationSdkVersion()
            throws Exception {
        // TODO(b/462818872): Switch to the Bouncy Castle provider when the tree is updated with
        // a new version that supports ML-DSA.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            // When rotating to a PQC signer, the previous rotated key should still be specified to
            // support all releases from the rotation SDK version to the version with PQC support.
            // In this case, the rotated RSA signer should still be specified and should target
            // Android T which is used by default for rotations.
            ApkSigner.SignerConfig firstSigner =
                    getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
            ApkSigner.SignerConfig secondSigner =
                    getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
            ApkSigner.SignerConfig thirdSigner =
                    getDefaultSignerConfigFromResources(ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            SigningCertificateLineage lineage = Resources.toSigningCertificateLineage(getClass(),
                    "rsa-rsa-mldsa-lineage-3-signers");
            List<ApkSigner.SignerConfig> signers = Arrays.asList(firstSigner, secondSigner,
                    thirdSigner);

            File signedApk = sign(
                    "original.apk",
                    new ApkSigner.Builder(signers)
                            .setV1SigningEnabled(true)
                            .setV2SigningEnabled(true)
                            .setV3SigningEnabled(true)
                            .setV4SigningEnabled(false)
                            .setSigningCertificateLineage(lineage));

            ApkVerifier.Result result = verify(signedApk, null);
            assertVerified(result);
            assertResultContainsSigners(result, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                    SECOND_RSA_2048_SIGNER_RESOURCE_NAME, ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            assertV31SignerTargetsMinApiLevel(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                    AndroidSdkVersion.T);
            assertV31SignerTargetsMinApiLevel(result, ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                    AndroidSdkVersion.C);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    public void testV1SigningRejectsInvalidZipEntryNames() throws Exception {
        // ZIP/JAR entry name cannot contain CR, LF, or NUL characters when the APK is being
        // JAR-signed.
        List<ApkSigner.SignerConfig> signers =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));

        assertThrows(
                ApkFormatException.class,
                () ->
                        sign(
                                "v1-only-with-cr-in-entry-name.apk",
                                new ApkSigner.Builder(signers).setV1SigningEnabled(true)));
        assertThrows(
                ApkFormatException.class,
                () ->
                        sign(
                                "v1-only-with-lf-in-entry-name.apk",
                                new ApkSigner.Builder(signers).setV1SigningEnabled(true)));
        assertThrows(
                ApkFormatException.class,
                () ->
                        sign(
                                "v1-only-with-nul-in-entry-name.apk",
                                new ApkSigner.Builder(signers).setV1SigningEnabled(true)));
    }

    @Test
    public void testV1SigningAllowedWithMaximumNumberOfSigners() throws Exception {
        // The APK Signature Scheme v1 supports a maximum of 10 signers; this test verifies a
        // signing config with the maximum number of signers is allowed to sign the APK.
        List<ApkSigner.SignerConfig> signers = List.of(
                getDefaultSignerConfigFromResources("dsa-1024"),
                getDefaultSignerConfigFromResources("dsa-2048"),
                getDefaultSignerConfigFromResources("dsa-3072"),
                getDefaultSignerConfigFromResources("rsa-1024"),
                getDefaultSignerConfigFromResources("rsa-2048"),
                getDefaultSignerConfigFromResources("rsa-3072"),
                getDefaultSignerConfigFromResources("rsa-4096"),
                getDefaultSignerConfigFromResources("rsa-8192"),
                getDefaultSignerConfigFromResources("ec-p256"),
                getDefaultSignerConfigFromResources("ec-p384")
        );
        sign("original.apk",
                new ApkSigner.Builder(signers)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false));
    }

    @Test
    public void testV1SigningRejectedWithMoreThanMaximumNumberOfSigners() throws Exception {
        // This test ensures a v1 signing config with more than the maximum supported number
        // of signers will fail to sign.
        List<ApkSigner.SignerConfig> signers = List.of(
                getDefaultSignerConfigFromResources("dsa-1024"),
                getDefaultSignerConfigFromResources("dsa-2048"),
                getDefaultSignerConfigFromResources("dsa-3072"),
                getDefaultSignerConfigFromResources("rsa-1024"),
                getDefaultSignerConfigFromResources("rsa-2048"),
                getDefaultSignerConfigFromResources("rsa-3072"),
                getDefaultSignerConfigFromResources("rsa-4096"),
                getDefaultSignerConfigFromResources("rsa-8192"),
                getDefaultSignerConfigFromResources("ec-p256"),
                getDefaultSignerConfigFromResources("ec-p384"),
                getDefaultSignerConfigFromResources("ec-p521")
        );
        assertThrows(IllegalArgumentException.class, () ->
            sign("original.apk",
                    new ApkSigner.Builder(signers)
                            .setV1SigningEnabled(true)
                            .setV2SigningEnabled(false)
                            .setV3SigningEnabled(false)
                            .setV4SigningEnabled(false)));
    }

    @Test
    public void testV2SigningAllowedWithMaximumNumberOfSigners() throws Exception {
        // The APK Signature Scheme v2 supports a maximum of 10 signers; this test verifies a
        // signing config with the maximum number of signers is allowed to sign the APK.
        List<ApkSigner.SignerConfig> signers = List.of(
                getDefaultSignerConfigFromResources("dsa-1024"),
                getDefaultSignerConfigFromResources("dsa-2048"),
                getDefaultSignerConfigFromResources("dsa-3072"),
                getDefaultSignerConfigFromResources("rsa-1024"),
                getDefaultSignerConfigFromResources("rsa-2048"),
                getDefaultSignerConfigFromResources("rsa-3072"),
                getDefaultSignerConfigFromResources("rsa-4096"),
                getDefaultSignerConfigFromResources("rsa-8192"),
                getDefaultSignerConfigFromResources("ec-p256"),
                getDefaultSignerConfigFromResources("ec-p384")
        );
        sign("original.apk",
                new ApkSigner.Builder(signers)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false));
    }

    @Test
    public void testV2SigningRejectedWithMoreThanMaximumNumberOfSigners() throws Exception {
        // This test ensures a v2 signing config with more than the maximum supported number
        // of signers will fail to sign.
        List<ApkSigner.SignerConfig> signers = List.of(
                getDefaultSignerConfigFromResources("dsa-1024"),
                getDefaultSignerConfigFromResources("dsa-2048"),
                getDefaultSignerConfigFromResources("dsa-3072"),
                getDefaultSignerConfigFromResources("rsa-1024"),
                getDefaultSignerConfigFromResources("rsa-2048"),
                getDefaultSignerConfigFromResources("rsa-3072"),
                getDefaultSignerConfigFromResources("rsa-4096"),
                getDefaultSignerConfigFromResources("rsa-8192"),
                getDefaultSignerConfigFromResources("ec-p256"),
                getDefaultSignerConfigFromResources("ec-p384"),
                getDefaultSignerConfigFromResources("ec-p521")
        );
        assertThrows(IllegalArgumentException.class, () ->
                sign("original.apk",
                        new ApkSigner.Builder(signers)
                                .setV1SigningEnabled(false)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(false)
                                .setV4SigningEnabled(false)));
    }

    @Test
    public void testWeirdZipCompressionMethod() throws Exception {
        // Any ZIP compression method other than STORED is treated as DEFLATED by Android.
        // This APK declares compression method 21 (neither STORED nor DEFLATED) for CERT.RSA entry,
        // but the entry is actually Deflate-compressed.
        List<ApkSigner.SignerConfig> signers =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        sign("weird-compression-method.apk", new ApkSigner.Builder(signers));
    }

    @Test
    public void testZipCompressionMethodMismatchBetweenLfhAndCd() throws Exception {
        // Android Package Manager ignores compressionMethod field in Local File Header and always
        // uses the compressionMethod from Central Directory instead.
        // In this APK, compression method of CERT.RSA is declared as STORED in Local File Header
        // and as DEFLATED in Central Directory. The entry is actually Deflate-compressed.
        List<ApkSigner.SignerConfig> signers =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        sign("mismatched-compression-method.apk", new ApkSigner.Builder(signers));
    }

    @Test
    public void testDebuggableApk() throws Exception {
        // APK which uses a boolean value "true" in its android:debuggable
        final String debuggableBooleanApk = "debuggable-boolean.apk";
        List<ApkSigner.SignerConfig> signers =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        // Signing debuggable APKs is permitted by default
        sign(debuggableBooleanApk, new ApkSigner.Builder(signers));
        // Signing debuggable APK succeeds when explicitly requested
        sign(debuggableBooleanApk, new ApkSigner.Builder(signers).setDebuggableApkPermitted(true));

        // Signing debuggable APK fails when requested
        assertThrows(
                SignatureException.class,
                () ->
                        sign(
                                debuggableBooleanApk,
                                new ApkSigner.Builder(signers).setDebuggableApkPermitted(false)));

        // APK which uses a reference value, pointing to boolean "false", in its android:debuggable
        final String debuggableResourceApk = "debuggable-resource.apk";
        // When we permit signing regardless of whether the APK is debuggable, the value of
        // android:debuggable should be ignored.
        sign(debuggableResourceApk, new ApkSigner.Builder(signers).setDebuggableApkPermitted(true));

        // When we disallow signing debuggable APKs, APKs with android:debuggable being a resource
        // reference must be rejected, because there's no easy way to establish whether the resolved
        // boolean value is the same for all resource configurations.
        assertThrows(
                SignatureException.class,
                () ->
                        sign(
                                debuggableResourceApk,
                                new ApkSigner.Builder(signers).setDebuggableApkPermitted(false)));
    }

    @Test
    public void testV3SigningWithSignersNotInLineageFails() throws Exception {
        // APKs signed with the v3 scheme after a key rotation must specify the lineage containing
        // the proof of rotation. This test verifies that the signing will fail if the provided
        // signers are not in the specified lineage.
        List<ApkSigner.SignerConfig> signers =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(getClass(), "rsa-1024-lineage-2-signers");
        assertThrows(
                IllegalStateException.class,
                () ->
                        sign(
                                "original.apk",
                                new ApkSigner.Builder(signers)
                                        .setSigningCertificateLineage(lineage)));
    }

    @Test
    public void testSigningWithLineageRequiresOldestSignerForV1AndV2() throws Exception {
        // After a key rotation the oldest signer must still be specified for v1 and v2 signing.
        // The lineage contains the proof of rotation and will be used to determine the oldest
        // signer.
        ApkSigner.SignerConfig firstSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig secondSigner =
                getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig thirdSigner =
                getDefaultSignerConfigFromResources(THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(getClass(), "rsa-2048-lineage-3-signers");

        // Verifies that the v1 signing scheme requires the oldest signer after a key rotation.
        List<ApkSigner.SignerConfig> signers = Collections.singletonList(thirdSigner);
        try {
            sign(
                    "original.apk",
                    new ApkSigner.Builder(signers)
                            .setV1SigningEnabled(true)
                            .setV2SigningEnabled(false)
                            .setV3SigningEnabled(true)
                            .setSigningCertificateLineage(lineage));
            fail(
                    "The signing should have failed due to the oldest signer in the lineage not"
                            + " being provided for v1 signing");
        } catch (IllegalArgumentException expected) {
        }

        // Verifies that the v2 signing scheme requires the oldest signer after a key rotation.
        try {
            sign(
                    "original.apk",
                    new ApkSigner.Builder(signers)
                            .setV1SigningEnabled(false)
                            .setV2SigningEnabled(true)
                            .setV3SigningEnabled(true)
                            .setSigningCertificateLineage(lineage));
            fail(
                    "The signing should have failed due to the oldest signer in the lineage not"
                            + " being provided for v2 signing");
        } catch (IllegalArgumentException expected) {
        }

        // Verifies that when only the v3 signing scheme is requested the oldest signer does not
        // need to be provided.
        sign(
                "original.apk",
                new ApkSigner.Builder(signers)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));

        // Verifies that an intermediate signer in the lineage is not sufficient to satisfy the
        // requirement that the oldest signer be provided for v1 and v2 signing.
        signers = Arrays.asList(secondSigner, thirdSigner);
        try {
            sign(
                    "original.apk",
                    new ApkSigner.Builder(signers)
                            .setV1SigningEnabled(true)
                            .setV2SigningEnabled(true)
                            .setV3SigningEnabled(true)
                            .setSigningCertificateLineage(lineage));
            fail(
                    "The signing should have failed due to the oldest signer in the lineage not"
                            + " being provided for v1/v2 signing");
        } catch (IllegalArgumentException expected) {
        }

        // Verifies that the signing is successful when the oldest and newest signers are provided
        // and that intermediate signers are not required.
        signers = Arrays.asList(firstSigner, thirdSigner);
        sign(
                "original.apk",
                new ApkSigner.Builder(signers)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setSigningCertificateLineage(lineage));
    }

    @Test
    public void testV3SigningWithMultipleSignersAndNoLineageFails() throws Exception {
        // The v3 signing scheme does not support multiple signers; if multiple signers are provided
        // it is assumed these signers are part of the lineage. This test verifies v3 signing
        // fails if multiple signers are provided without a lineage.
        ApkSigner.SignerConfig firstSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig secondSigner =
                getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        List<ApkSigner.SignerConfig> signers = Arrays.asList(firstSigner, secondSigner);
        assertThrows(
                IllegalStateException.class,
                () ->
                        sign(
                                "original.apk",
                                new ApkSigner.Builder(signers)
                                        .setV1SigningEnabled(true)
                                        .setV2SigningEnabled(true)
                                        .setV3SigningEnabled(true)));
    }

    @Test
    public void testLineageCanBeReadAfterV3Signing() throws Exception {
        SigningCertificateLineage.SignerConfig firstSigner =
                Resources.toLineageSignerConfig(getClass(), FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig secondSigner =
                Resources.toLineageSignerConfig(getClass(), SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage =
                new SigningCertificateLineage.Builder(firstSigner, secondSigner).build();
        List<ApkSigner.SignerConfig> signerConfigs =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        File out =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(signerConfigs)
                                .setV3SigningEnabled(true)
                                .setSigningCertificateLineage(lineage));
        SigningCertificateLineage lineageFromApk = SigningCertificateLineage.readFromApkFile(out);
        assertTrue(
                "The first signer was not in the lineage from the signed APK",
                lineageFromApk.isSignerInLineage((firstSigner)));
        assertTrue(
                "The second signer was not in the lineage from the signed APK",
                lineageFromApk.isSignerInLineage((secondSigner)));
    }

    @Test
    public void testPublicKeyHasPositiveModulusAfterSigning() throws Exception {
        // The V2 and V3 signature schemes include the public key from the certificate in the
        // signing block. If a certificate with an RSAPublicKey is improperly encoded with a
        // negative modulus this was previously written to the signing block as is and failed on
        // device verification since on device the public key in the certificate was reencoded with
        // the correct encoding for the modulus. This test uses an improperly encoded certificate to
        // sign an APK and verifies that the public key in the signing block is corrected with a
        // positive modulus to allow on device installs / updates.
        List<ApkSigner.SignerConfig> signersList =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(
                                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                                FIRST_RSA_2048_SIGNER_CERT_WITH_NEGATIVE_MODULUS));
        File signedApk =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(signersList)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true));
        RSAPublicKey v2PublicKey =
                getRSAPublicKeyFromSigningBlock(
                        signedApk, ApkSigningBlockUtils.VERSION_APK_SIGNATURE_SCHEME_V2);
        assertTrue(
                "The modulus in the public key in the V2 signing block must not be negative",
                v2PublicKey.modulus.compareTo(BigInteger.ZERO) > 0);
        RSAPublicKey v3PublicKey =
                getRSAPublicKeyFromSigningBlock(
                        signedApk, ApkSigningBlockUtils.VERSION_APK_SIGNATURE_SCHEME_V3);
        assertTrue(
                "The modulus in the public key in the V3 signing block must not be negative",
                v3PublicKey.modulus.compareTo(BigInteger.ZERO) > 0);
    }

    @Test
    public void testV4State_disableV2V3EnableV4_fails() throws Exception {
        ApkSigner.SignerConfig signer =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);

        assertThrows(
                IllegalStateException.class,
                () ->
                        sign(
                                "original.apk",
                                new ApkSigner.Builder(Collections.singletonList(signer))
                                        .setV1SigningEnabled(true)
                                        .setV2SigningEnabled(false)
                                        .setV3SigningEnabled(false)
                                        .setV4SigningEnabled(true)));
    }

    @Test
    public void testSignApk_stampFile() throws Exception {
        List<ApkSigner.SignerConfig> signers =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        ApkSigner.SignerConfig sourceStampSigner =
                getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        MessageDigest messageDigest = MessageDigest.getInstance("SHA-256");
        messageDigest.update(sourceStampSigner.getCertificates().get(0).getEncoded());
        byte[] expectedStampCertificateDigest = messageDigest.digest();

        File signedApkFile =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(signers)
                                .setV1SigningEnabled(true)
                                .setSourceStampSignerConfig(sourceStampSigner));

        try (RandomAccessFile f = new RandomAccessFile(signedApkFile, "r")) {
            DataSource signedApk = DataSources.asDataSource(f, 0, f.length());

            ApkUtils.ZipSections zipSections = findZipSections(signedApk);
            List<CentralDirectoryRecord> cdRecords =
                    V1SchemeVerifier.parseZipCentralDirectory(signedApk, zipSections);
            CentralDirectoryRecord stampCdRecord = null;
            for (CentralDirectoryRecord cdRecord : cdRecords) {
                if (SOURCE_STAMP_CERTIFICATE_HASH_ZIP_ENTRY_NAME.equals(cdRecord.getName())) {
                    stampCdRecord = cdRecord;
                    break;
                }
            }
            assertNotNull(stampCdRecord);
            byte[] actualStampCertificateDigest =
                    LocalFileRecord.getUncompressedData(
                            signedApk, stampCdRecord, zipSections.getZipCentralDirectoryOffset());
            assertArrayEquals(expectedStampCertificateDigest, actualStampCertificateDigest);
        }
    }

    @Test
    public void testSignApk_existingStampFile_sameSourceStamp() throws Exception {
        List<ApkSigner.SignerConfig> signers =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        ApkSigner.SignerConfig sourceStampSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);

        File signedApk =
                sign(
                        "original-with-stamp-file.apk",
                        new ApkSigner.Builder(signers)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true)
                                .setSourceStampSignerConfig(sourceStampSigner));

        ApkVerifier.Result sourceStampVerificationResult =
                verify(signedApk, /* minSdkVersionOverride= */ null);
        assertSourceStampVerified(signedApk, sourceStampVerificationResult);
    }

    @Test
    public void testSignApk_existingStampFile_differentSourceStamp() throws Exception {
        List<ApkSigner.SignerConfig> signers =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        ApkSigner.SignerConfig sourceStampSigner =
                getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);

        Exception exception =
                assertThrows(
                        ApkFormatException.class,
                        () ->
                                sign(
                                        "original-with-stamp-file.apk",
                                        new ApkSigner.Builder(signers)
                                                .setV1SigningEnabled(true)
                                                .setV2SigningEnabled(true)
                                                .setV3SigningEnabled(true)
                                                .setSourceStampSignerConfig(sourceStampSigner)));
        assertEquals(
                String.format(
                        "Cannot generate SourceStamp. APK contains an existing entry with the"
                                + " name: %s, and it is different than the provided source stamp"
                                + " certificate",
                        SOURCE_STAMP_CERTIFICATE_HASH_ZIP_ENTRY_NAME),
                exception.getMessage());
    }

    @Test
    public void testSignApk_existingStampFile_differentSourceStamp_forceOverwrite()
            throws Exception {
        List<ApkSigner.SignerConfig> signers =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        ApkSigner.SignerConfig sourceStampSigner =
                getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);

        File signedApk =
                sign(
                        "original-with-stamp-file.apk",
                        new ApkSigner.Builder(signers)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true)
                                .setForceSourceStampOverwrite(true)
                                .setSourceStampSignerConfig(sourceStampSigner));

        ApkVerifier.Result sourceStampVerificationResult =
                verify(signedApk, /* minSdkVersionOverride= */ null);
        assertSourceStampVerified(signedApk, sourceStampVerificationResult);
    }

    @Test
    public void testSignApk_stampBlock_noStampGenerated() throws Exception {
        List<ApkSigner.SignerConfig> signersList =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));

        File signedApkFile =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(signersList)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true));

        try (RandomAccessFile f = new RandomAccessFile(signedApkFile, "r")) {
            DataSource signedApk = DataSources.asDataSource(f, 0, f.length());

            ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(signedApk);
            ApkSigningBlockUtils.Result result =
                    new ApkSigningBlockUtils.Result(ApkSigningBlockUtils.VERSION_SOURCE_STAMP);
            assertThrows(
                    ApkSigningBlockUtils.SignatureNotFoundException.class,
                    () ->
                            ApkSigningBlockUtils.findSignature(
                                    signedApk,
                                    zipSections,
                                    ApkSigningBlockUtils.VERSION_SOURCE_STAMP,
                                    result));
        }
    }

    @Test
    public void testSignApk_stampBlock_whenV1SignaturePresent() throws Exception {
        List<ApkSigner.SignerConfig> signersList =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        ApkSigner.SignerConfig sourceStampSigner =
                getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);

        File signedApk =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(signersList)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(false)
                                .setV3SigningEnabled(false)
                                .setV4SigningEnabled(false)
                                .setSourceStampSignerConfig(sourceStampSigner));

        ApkVerifier.Result sourceStampVerificationResult =
                verify(signedApk, /* minSdkVersionOverride= */ null);
        assertSourceStampVerified(signedApk, sourceStampVerificationResult);
    }

    @Test
    public void testSignApk_stampBlock_whenV2SignaturePresent() throws Exception {
        List<ApkSigner.SignerConfig> signersList =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        ApkSigner.SignerConfig sourceStampSigner =
                getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);

        File signedApk =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(signersList)
                                .setV1SigningEnabled(false)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(false)
                                .setSourceStampSignerConfig(sourceStampSigner));

        ApkVerifier.Result sourceStampVerificationResult =
                verifyForMinSdkVersion(signedApk, /* minSdkVersion= */ AndroidSdkVersion.N);
        assertSourceStampVerified(signedApk, sourceStampVerificationResult);
    }

    @Test
    public void testSignApk_stampBlock_whenV3SignaturePresent() throws Exception {
        List<ApkSigner.SignerConfig> signersList =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        ApkSigner.SignerConfig sourceStampSigner =
                getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);

        File signedApk =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(signersList)
                                .setV1SigningEnabled(false)
                                .setV2SigningEnabled(false)
                                .setV3SigningEnabled(true)
                                .setSourceStampSignerConfig(sourceStampSigner));

        ApkVerifier.Result sourceStampVerificationResult =
                verifyForMinSdkVersion(signedApk, /* minSdkVersion= */ AndroidSdkVersion.P);
        assertSourceStampVerified(signedApk, sourceStampVerificationResult);
    }

    @Test
    public void testSignApk_stampBlock_withStampLineage() throws Exception {
        List<ApkSigner.SignerConfig> signersList =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        ApkSigner.SignerConfig sourceStampSigner =
                getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage sourceStampLineage =
                Resources.toSigningCertificateLineage(
                        getClass(), LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        File signedApk =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(signersList)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true)
                                .setSourceStampSignerConfig(sourceStampSigner)
                                .setSourceStampSigningCertificateLineage(sourceStampLineage));

        ApkVerifier.Result sourceStampVerificationResult =
                verify(signedApk, /* minSdkVersion= */ null);
        assertSourceStampVerified(signedApk, sourceStampVerificationResult);
    }

    @Test
    public void testSignApk_Pinlist() throws Exception {
        List<ApkSigner.SignerConfig> rsa2048SignerConfig =
            Collections.singletonList(
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        assertGolden(
            "pinsapp-unsigned.apk",
            "golden-pinsapp-signed.apk",
            new ApkSigner.Builder(rsa2048SignerConfig)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setVerityEnabled(true)
                .setAlignmentPreserved(true));
        assertTrue("pinlist.meta file must be in the signed APK.",
            resourceZipFileContains("golden-pinsapp-signed.apk", "pinlist.meta"));
    }

    @Test
    public void testSignApk_MalformedPinlist_throwsApkFormatException() throws Exception {
        List<ApkSigner.SignerConfig> rsa2048SignerConfig =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        byte[] apkBytes = Resources.toByteArray(getClass(), "pinsapp-unsigned.apk");
        byte[] originalPinlist = "AndroidManifest.xml\n".getBytes(StandardCharsets.UTF_8);
        byte[] malformedPinlist = "[unclosed          \n".getBytes(StandardCharsets.UTF_8);
        int offset = -1;
        for (int i = 0; i <= apkBytes.length - originalPinlist.length; i++) {
            if (Arrays.equals(
                    Arrays.copyOfRange(apkBytes, i, i + originalPinlist.length),
                    originalPinlist)) {
                offset = i;
                break;
            }
        }
        assertTrue(offset >= 0);
        System.arraycopy(malformedPinlist, 0, apkBytes, offset, malformedPinlist.length);

        ApkFormatException exception =
                assertThrows(
                        ApkFormatException.class,
                        () ->
                                sign(
                                        DataSources.asDataSource(ByteBuffer.wrap(apkBytes)),
                                        new ApkSigner.Builder(rsa2048SignerConfig)));
        assertTrue(
                exception
                        .getMessage()
                        .startsWith("Bad " + Hints.PIN_HINT_ASSET_ZIP_ENTRY_NAME + ": "));
        assertTrue(exception.getMessage().contains("[unclosed"));
    }

    @Test
    public void testSignApk_apkWithZip64Records_signsAndVerifiesSuccessfully() throws Exception {
        // When any of the fields in the Local File Header or Central Directory Record exceed
        // the value that can be stored in 32-bits, then the value is written as 0xffffffff and
        // the actual value is written to the Zip64 record within the extra field of the current
        // block; for APKs, these fields are uncompressed size, compressed size, and local file
        // header offset. This test uses an APK with assets records that have been modified to
        // write the 0xffffffff values for combinations of these fields in both the local file
        // header as well as the central directory record; the actual size of these fields is then
        // written in the corresponding field in the Zip64 record. During signing, all of these
        // fields need to be read and preserved when writing the records back to the APK.
        List<ApkSigner.SignerConfig> rsa2048SignerConfig =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));

        File signedApk =
                sign(
                        "v1v2v3-with-zip64-records.apk",
                        new ApkSigner.Builder(rsa2048SignerConfig)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true));

        ApkVerifier.Result result = verify(signedApk, null);
        assertVerified(result);
    }

    @Test
    public void testSignApk_apkWithZip64Eocd_signsAndVerifiesSuccessfully() throws Exception {
        // The APK used in this test has been modified with a zip64 end of central directory
        // record; the standard end of central directory record has the max value markers
        // indicating that a zip64 EoCD is present, but the values in the zip64 fields are the
        // standard values. While this generally shouldn't be the case, it provides a good test
        // case to verify zip64 EoCD parsing as well as rewriting a standard zip EoCD record
        // as part of the signing process.
        List<ApkSigner.SignerConfig> rsa2048SignerConfig =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));

        File signedApk =
                sign(
                        "original-with-zip64-eocd.apk",
                        new ApkSigner.Builder(rsa2048SignerConfig)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true));

        ApkVerifier.Result result = verify(signedApk, null);
        assertVerified(result);
    }

    @Test
    public void testSignApk_apkWithOver64kFiles_signsAndVerifiesSuccessfully() throws Exception {
        // The APK used for this test has been updated to include over 64k files which puts it
        // over the threshold for a standard zip end of central directory. This test verifies
        // the zip64 end of central directory record is properly parsed, and since the output
        // will also require zip64, that it is properly rewritten.
        List<ApkSigner.SignerConfig> rsa2048SignerConfig =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));

        File signedApk =
                sign(
                        "original-with-over-64k-files.apk",
                        new ApkSigner.Builder(rsa2048SignerConfig)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true));

        ApkVerifier.Result result = verify(signedApk, null);
        assertVerified(result);
    }

    @Test
    public void testSignApk_apkWithExactly64kFiles_signsAndVerifiesSuccessfully() throws Exception {
        // The APK used for this test has been updated to include exactly 64k-1 files; this is a
        // unique edge case with zip files since the value 0xffff is used as a marker in the zip
        // end of central directory record to indicate that a zip64 end of central directory should
        // be present, but it is also a valid value for the field with no zip64 EoCD. This test
        // verifies when an existing APK has the exact maximum value for a zip EoCD record field
        // but doesn't actually require the zip64 EoCD, then the code properly treats the APK as
        // a standard zip file; this test will also verify that the signing process is able to
        // output an apporpriate zip64 EoCD since adding the V1 signatures will put the zip file
        // over the threshold of files for a standard zip.
        List<ApkSigner.SignerConfig> rsa2048SignerConfig =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));

        File signedApk =
                sign(
                        "original-with-64k-files.apk",
                        new ApkSigner.Builder(rsa2048SignerConfig)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true));

        ApkVerifier.Result result = verify(signedApk, null);
        assertVerified(result);
    }

    @Test
    public void testOtherSignersSignaturesPreserved_extraSigBlock_signatureAppended()
            throws Exception {
        // The DefaultApkSignerEngine contains support to append a signature to an existing
        // signing block; any existing signature blocks within the APK signing block should be
        // left intact except for the original verity padding block (since this is regenerated) and
        // the source stamp. This test verifies that an extra signature block is still in
        // the APK signing block after appending a V2 signature.
        List<ApkSigner.SignerConfig> ecP256SignerConfig = Collections.singletonList(
                getDefaultSignerConfigFromResources(EC_P256_SIGNER_RESOURCE_NAME));

        File signedApk = sign("v2-rsa-2048-with-extra-sig-block.apk",
                new ApkSigner.Builder(ecP256SignerConfig)
                .setV1SigningEnabled(false)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(false)
                .setV4SigningEnabled(false)
                .setOtherSignersSignaturesPreserved(true));

        ApkVerifier.Result result = verify(signedApk, null);
        assertVerified(result);
        assertResultContainsSigners(result, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                EC_P256_SIGNER_RESOURCE_NAME);
        assertSigningBlockContains(signedApk, Pair.of(EXTRA_BLOCK_VALUE, EXTRA_BLOCK_ID));
    }

    @Test
    public void testOtherSignersSignaturesPreserved_v1Only_signatureAppended() throws Exception {
        // This test verifies appending an additional V1 signature to an existing V1 signer behaves
        // similar to jarsigner where the APK is then verified as signed by both signers.
        List<ApkSigner.SignerConfig> ecP256SignerConfig = Collections.singletonList(
                getDefaultSignerConfigFromResources(EC_P256_SIGNER_RESOURCE_NAME));

        File signedApk = sign("v1-only-with-rsa-2048.apk",
                new ApkSigner.Builder(ecP256SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false)
                        .setOtherSignersSignaturesPreserved(true));

        ApkVerifier.Result result = verify(signedApk, null);
        assertVerified(result);
        assertResultContainsSigners(result, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                EC_P256_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testOtherSignersSignaturesPreserved_v3OnlyDifferentSigner_throwsException()
            throws Exception {
        // The V3 Signature Scheme only supports a single signer; if an attempt is made to append
        // a different signer to a V3 signature then an exception should be thrown.
        // The APK used for this test is signed with the ec-p256 signer so use the rsa-2048 to
        // attempt to append a different signature.
        List<ApkSigner.SignerConfig> rsa2048SignerConfig = Collections.singletonList(
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));

        assertThrows(IllegalStateException.class, () ->
                sign("v3-only-with-stamp.apk",
                    new ApkSigner.Builder(rsa2048SignerConfig)
                            .setV1SigningEnabled(false)
                            .setV2SigningEnabled(false)
                            .setV3SigningEnabled(true)
                            .setV4SigningEnabled(false)
                            .setOtherSignersSignaturesPreserved(true))
        );
    }

    @Test
    public void testOtherSignersSignaturesPreserved_v2OnlyAppendV2V3SameSigner_signatureAppended()
          throws Exception {
        // A V2 and V3 signature can be appended to an existing V2 signature if the same signer is
        // used to resign the APK; this could be used in a case where an APK was previously signed
        // with just the V2 signature scheme along with additional non-APK signing scheme signature
        // blocks and the signer wanted to preserve those existing blocks.
        List<ApkSigner.SignerConfig> rsa2048SignerConfig = Collections.singletonList(
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));

        File signedApk = sign("v2-rsa-2048-with-extra-sig-block.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setOtherSignersSignaturesPreserved(true));

        ApkVerifier.Result result = verify(signedApk, null);
        assertVerified(result);
        assertResultContainsSigners(result, FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        assertSigningBlockContains(signedApk, Pair.of(EXTRA_BLOCK_VALUE, EXTRA_BLOCK_ID));
    }

    @Test
    public void testOtherSignersSignaturesPreserved_v2OnlyAppendV3SameSigner_throwsException()
            throws Exception {
        // A V3 only signature cannot be appended to an existing V2 signature, even when using the
        // same signer, since the V2 signature would then not contain the stripping protection for
        // the V3 signature. If the same signer is being used then the signer should be configured
        // to resign using the V2 signature scheme as well as the V3 signature scheme.
        List<ApkSigner.SignerConfig> rsa2048SignerConfig = Collections.singletonList(
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));

        assertThrows(IllegalStateException.class, () ->
                sign("v2-rsa-2048-with-extra-sig-block.apk",
                    new ApkSigner.Builder(rsa2048SignerConfig)
                            .setV1SigningEnabled(false)
                            .setV2SigningEnabled(false)
                            .setV3SigningEnabled(true)
                            .setV4SigningEnabled(false)
                            .setOtherSignersSignaturesPreserved(true)));
    }

    @Test
    public void testOtherSignersSignaturesPreserved_v1v2IndividuallySign_signaturesAppended()
            throws Exception {
        // One of the primary requirements for appending signatures is when an APK has already
        // released with two signers; with the minimum signature scheme v2 requirement for target
        // SDK version 30+ each signer must be able to append their signature to the existing
        // signature block. This test verifies an APK with appended signatures verifies as expected
        // after a series of appending V1 and V2 signatures.
        List<ApkSigner.SignerConfig> rsa2048SignerConfig = Collections.singletonList(
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));
        List<ApkSigner.SignerConfig> ecP256SignerConfig = Collections.singletonList(
                getDefaultSignerConfigFromResources(EC_P256_SIGNER_RESOURCE_NAME));

        // When two parties are signing an APK the first must sign with both V1 and V2; this will
        // write the stripping-protection attribute to the V1 signature.
        File signedApk = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false));

        // The second party can then append their signature with both the V1 and V2 signature; this
        // will invalidate the V2 signature of the initial signer since the APK itself will be
        // modified with this signers V1 / jar signature.
        signedApk = sign(signedApk,
                new ApkSigner.Builder(ecP256SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false)
                        .setOtherSignersSignaturesPreserved(true));

        // The first party will then need to resign with just the V2 signature after its previous
        // signature was invalidated by the V1 signature of the second signer; however since this
        // signature is appended its previous V2 signature should be removed from the signature
        // block and replaced with this new signature while preserving the V2 signature of the
        // other signer.
        signedApk = sign(signedApk,
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false)
                        .setOtherSignersSignaturesPreserved(true));

        ApkVerifier.Result result = verify(signedApk, null);
        assertVerified(result);
        assertResultContainsSigners(result, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                EC_P256_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testOtherSignersSignaturesPreserved_v2BlockSizeLargerThanHeap_throwsException()
            throws Exception {
        // TODO(b/319479290) make the test run with a specific max heap size
        assumeTrue(Runtime.getRuntime().maxMemory() < 2147483647L);
        // When a V2 signature is appended to an existing signature, the bytes of the existing
        // block have to be obtained to create a new signature block with the requested signature
        // appended. If the existing signature block is larger than the heap size, then an
        // OutOfMemory error will be thrown when attempting to allocate the byte array for the
        // block. This test uses a modified APK with a nearly 2GB signature block length to verify
        // that the OutOfMemory error is handled when allocating the array and an
        // IllegalArgumentException is thrown instead.
        List<ApkSigner.SignerConfig> ecP256SignerConfig = Collections.singletonList(
                getDefaultSignerConfigFromResources(EC_P256_SIGNER_RESOURCE_NAME));

        assertThrows(IllegalArgumentException.class, () ->
                sign("incorrect-v2-block-size.apk",
                        new ApkSigner.Builder(ecP256SignerConfig)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(false)
                                .setV4SigningEnabled(false)
                                .setOtherSignersSignaturesPreserved(true)));
    }

    @Test
    public void testSetMinSdkVersionForRotation_lessThanT_noV31Block() throws Exception {
        // The V3.1 signing block is intended to allow APK signing key rotation to target T+, but
        // a minimum SDK version can be explicitly set for rotation; if it is less than T than
        // the rotated key will be included in the V3.0 block.
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        File signedApkMinRotationP = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));
        ApkVerifier.Result resultMinRotationP = verify(signedApkMinRotationP, null);
        // The V3.1 signature scheme was introduced in T; specifying an older SDK version as the
        // minimum for rotation should cause the APK to still be signed with rotation in the V3.0
        // signing block.
        File signedApkMinRotationS = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.S)
                        .setSigningCertificateLineage(lineage));
        ApkVerifier.Result resultMinRotationS = verify(signedApkMinRotationS, null);

        assertVerified(resultMinRotationP);
        assertFalse(resultMinRotationP.isVerifiedUsingV31Scheme());
        assertEquals(1, resultMinRotationP.getV3SchemeSigners().size());
        assertResultContainsSigners(resultMinRotationP, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        assertVerified(resultMinRotationS);
        assertFalse(resultMinRotationS.isVerifiedUsingV31Scheme());
        // While rotation is targeting S, signer blocks targeting specific SDK versions have not
        // been tested in previous platform releases; ensure only a single signer block with the
        // rotated key is in the V3 block.
        assertEquals(1, resultMinRotationS.getV3SchemeSigners().size());
        assertResultContainsSigners(resultMinRotationS, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testSetMinSdkVersionForRotation_TAndLater_v31Block() throws Exception {
        // When T or later is specified as the minimum SDK version for rotation, then a new V3.1
        // signing block should be created with the new rotated key, and the V3.0 signing block
        // should still be signed with the original key.
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
            Arrays.asList(
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
            Resources.toSigningCertificateLineage(
                ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        File signedApkMinRotationT = sign("original.apk",
            new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(false)
                .setMinSdkVersionForRotation(AndroidSdkVersion.T)
                .setSigningCertificateLineage(lineage));
        ApkVerifier.Result resultMinRotationT = verify(signedApkMinRotationT, null);
        // The API level for a release after T is not yet defined, so for now treat it as T + 1.
        File signedApkMinRotationU = sign("original.apk",
            new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(false)
                .setMinSdkVersionForRotation(AndroidSdkVersion.T + 1)
                .setSigningCertificateLineage(lineage));
        ApkVerifier.Result resultMinRotationU = verify(signedApkMinRotationU, null);

        assertVerified(resultMinRotationT);
        assertTrue(resultMinRotationT.isVerifiedUsingV31Scheme());
        assertResultContainsSigners(resultMinRotationT, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
            SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        assertV31SignerTargetsMinApiLevel(resultMinRotationT, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
            AndroidSdkVersion.T);
        assertVerified(resultMinRotationU);
        assertTrue(resultMinRotationU.isVerifiedUsingV31Scheme());
        assertResultContainsSigners(resultMinRotationU, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
            SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        assertV31SignerTargetsMinApiLevel(resultMinRotationU, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
            AndroidSdkVersion.T + 1);
    }

    @Test
    public void testSetMinSdkVersionForRotation_targetTNoOriginalSigner_fails() throws Exception {
        // Similar to the V1 and V2 signatures schemes, if an app is targeting P or later with
        // rotation targeting T, the original signer must be provided so that it can be used in the
        // V3.0 signing block; if it is not provided the signer should throw an Exception.
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage = List
            .of(getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
            Resources.toSigningCertificateLineage(
                ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        assertThrows(IllegalArgumentException.class, () ->
            sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                    .setV1SigningEnabled(false)
                    .setV2SigningEnabled(false)
                    .setV3SigningEnabled(true)
                    .setV4SigningEnabled(false)
                    .setMinSdkVersion(28)
                    .setMinSdkVersionForRotation(AndroidSdkVersion.T)
                    .setSigningCertificateLineage(lineage)));
    }

    @Test
    public void testSetMinSdkVersionForRotation_targetTAndApkMinSdkT_onlySignsV3Block()
            throws Exception {
        // A V3.1 signing block should only exist alongside a V3.0 signing block; if an APK's
        // min SDK version is greater than or equal to the SDK version for rotation then the
        // original signer should not be required, and the rotated signing key should be in
        // a V3.0 signing block.
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage = List
            .of(getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
            Resources.toSigningCertificateLineage(
                ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        File signedApk = sign("original.apk",
            new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                .setV1SigningEnabled(false)
                .setV2SigningEnabled(false)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(false)
                .setMinSdkVersion(V3SchemeConstants.MIN_SDK_WITH_V31_SUPPORT)
                .setMinSdkVersionForRotation(V3SchemeConstants.MIN_SDK_WITH_V31_SUPPORT)
                .setSigningCertificateLineage(lineage));
        ApkVerifier.Result result = verifyForMinSdkVersion(signedApk,
            V3SchemeConstants.MIN_SDK_WITH_V31_SUPPORT);

        assertVerified(result);
        assertFalse(result.isVerifiedUsingV31Scheme());
        assertResultContainsSigners(result, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
            SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testSetMinSdkVersionForRotation_targetTWithSourceStamp_noWarnings()
            throws Exception {
        // Source stamp verification will report a warning if a stamp signature is not found for any
        // of the APK Signature Schemes used to sign the APK. This test verifies an APK signed with
        // a rotated key in the v3.1 block and a source stamp successfully verifies, including the
        // source stamp, without any warnings.
        ApkSigner.SignerConfig rsa2048OriginalSignerConfig = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        rsa2048OriginalSignerConfig,
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.T)
                        .setSigningCertificateLineage(lineage)
                        .setSourceStampSignerConfig(rsa2048OriginalSignerConfig));
        ApkVerifier.Result result = verify(signedApk, null);

        assertResultContainsSigners(result, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        assertV31SignerTargetsMinApiLevel(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.T);
        assertSourceStampVerified(signedApk, result);
    }

    @Test
    public void testSetRotationTargetsDevRelease_target34_v30SignerTargetsAtLeast34()
            throws Exception {
        // During development of a new platform release the new platform will use the SDK version
        // of the previously released platform, so in order to test rotation on a new platform
        // release it must target the SDK version of the previous platform. However an APK signed
        // with the v3.1 signature scheme and targeting rotation on the previous platform release X
        // would still use rotation if that APK were installed on a device running release version
        // X. To support targeting rotation on the main branch, the v3.1 signature scheme supports
        // a rotation-targets-dev-release attribute; this allows the APK to use the v3.1 signer
        // block on a development platform with SDK version X while a release platform X will
        // skip this signer block when it sees this additional attribute. To ensure that the APK
        // will still target the released platform X, the v3.0 signer must have a maxSdkVersion
        // of at least X for the signer.
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        int rotationMinSdkVersion = 10000;

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setMinSdkVersionForRotation(rotationMinSdkVersion)
                        .setSigningCertificateLineage(lineage)
                        .setRotationTargetsDevRelease(true));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertTrue(result.getV31SchemeSigners().get(0).getRotationTargetsDevRelease());
        assertResultContainsSigners(result, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        assertTrue(result.getV3SchemeSigners().get(0).getMaxSdkVersion() >= rotationMinSdkVersion);
    }

    @Test
    public void testV3_rotationMinSdkVersionLessThanTV3Only_origSignerNotRequired()
            throws Exception {
        // The v3.1 signature scheme allows a rotation-min-sdk-version be specified to target T+
        // for rotation; however if this value is less than the expected SDK version of T, then
        // apksig should just use the rotated signing key in the v3.0 block. An APK that targets
        // P+ that wants to use rotation in the v3.0 signing block should only need to provide
        // the rotated signing key and lineage; this test ensures this behavior when the
        // rotation-min-sdk-version is set to a value > P and < T.
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        File signedApkRotationOnQ = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setMinSdkVersion(AndroidSdkVersion.P)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.Q)
                        .setSigningCertificateLineage(lineage));
        ApkVerifier.Result resultRotationOnQ = verify(signedApkRotationOnQ, AndroidSdkVersion.P);

        assertVerified(resultRotationOnQ);
        assertEquals(1, resultRotationOnQ.getV3SchemeSigners().size());
        assertFalse(resultRotationOnQ.isVerifiedUsingV31Scheme());
        assertResultContainsSigners(resultRotationOnQ, true, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV31_rotationMinSdkVersionEqualsMinSdkVersion_v3SignerPresent()
            throws Exception {
        // The SDK version for Sv2 (32) is used as the minSdkVersion for the V3.1 signature
        // scheme to allow rotation to target the T development platform; this will be updated
        // to the real SDK version of T once its SDK is finalized. This test verifies if a
        // package has Sv2 as its minSdkVersion, the signing can complete as expected with the
        // v3 block signed by the original signer and targeting just Sv2, and the v3.1 block
        // signed by the rotated signer and targeting the dev release of Sv2 and all later releases.
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        File signedApk = sign("original-minSdk32.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setMinSdkVersionForRotation(V3SchemeConstants.MIN_SDK_WITH_V31_SUPPORT)
                        .setSigningCertificateLineage(lineage));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertEquals(AndroidSdkVersion.Sv2, result.getV3SchemeSigners().get(0).getMaxSdkVersion());
    }

    @Test
    public void testV31_rotationMinSdkVersionTWithoutLineage_v30VerificationSucceeds()
            throws Exception {
        // apksig allows setting a rotation-min-sdk-version without providing a rotated signing
        // key / lineage; however in the absence of rotation, the rotation-min-sdk-version should
        // be a no-op, and the stripping protection attribute should not be written to the v3.0
        // signer.
        List<ApkSigner.SignerConfig> rsa2048SignerConfig =
                Collections.singletonList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME));

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setMinSdkVersionForRotation(V3SchemeConstants.MIN_SDK_WITH_V31_SUPPORT));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertFalse(result.isVerifiedUsingV31Scheme());
        assertTrue(result.isVerifiedUsingV3Scheme());
    }

    @Test
    public void testV31_rotationMinSdkVersionDefault_rotationTargetsT() throws Exception {
        // The v3.1 signature scheme was introduced in T to allow developers to target T+ for
        // rotation due to known issues with rotation on previous platform releases. This test
        // verifies an APK signed with a rotated signing key defaults to the original signing
        // key used in the v3 signing block for pre-T devices, and the rotated signing key used
        // in the v3.1 signing block for T+ devices.
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setSigningCertificateLineage(lineage));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(AndroidSdkVersion.Sv2, result.getV3SchemeSigners().get(0).getMaxSdkVersion());
        assertV31SignerTargetsMinApiLevel(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.T);
    }

    @Test
    public void testV31_rotationMinSdkVersionP_rotationTargetsP() throws Exception {
        // While the V3.1 signature scheme will target T by default, a package that has
        // previously rotated can provide a rotation-min-sdk-version less than T to continue
        // using the rotated signing key in the v3.0 block.
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertFalse(result.isVerifiedUsingV31Scheme());
    }

    @Test
    public void testV31_rotationMinSdkVersionDevRelease_rotationTargetsDevRelease()
            throws Exception {
        // The V3.1 signature scheme can be used to target rotation for a development release;
        // a development release uses the SDK version of the previously finalized release until
        // its own SDK is finalized. This test verifies if the rotation-min-sdk-version is set to
        // the current development release, then the resulting APK should target the previously
        // finalized release and the rotation-targets-dev-release attribute should be set for
        // the signer.
        // If the development release is less than the first release that supports V3.1, then
        // a development release is not currently supported.
        assumeTrue(V3SchemeConstants.DEV_RELEASE >= V3SchemeConstants.MIN_SDK_WITH_V31_SUPPORT);
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setMinSdkVersionForRotation(V3SchemeConstants.DEV_RELEASE)
                        .setSigningCertificateLineage(lineage));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(V3SchemeConstants.PROD_RELEASE,
                result.getV31SchemeSigners().get(0).getMinSdkVersion());
        assertTrue(result.getV31SchemeSigners().get(0).getRotationTargetsDevRelease());
        // The maxSdkVersion for the V3 signer should overlap with the minSdkVersion for the V3.1
        // signer.
        assertEquals(V3SchemeConstants.PROD_RELEASE,
                result.getV3SchemeSigners().get(0).getMaxSdkVersion());
    }


    @Test
    public void testV31_oneTargetedSigningConfigT_targetsT() throws Exception {
        // The V3.1 signature scheme supports targeting a signing config for devices running
        // T+. This test verifies a single signing config targeting T+ is written to the v3.1
        // block, and the original signer is used for pre-T devices in the v3.0 block. This
        // is functionally equivalent to calling setMinSdkVersionForRotation(AndroidSdkVersion.T).
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig targetedSigner = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.T, lineage);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, targetedSigner);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(AndroidSdkVersion.Sv2, result.getV3SchemeSigners().get(0).getMaxSdkVersion());
        assertV31SignerTargetsMinApiLevel(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.T);
        assertEquals(1, result.getV31SchemeSigners().size());
        assertLineageContainsExpectedSigners(
                result.getV31SchemeSigners().get(0).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV31_oneTargetedSigningConfig10000_targets10000() throws Exception {
        // When a signing config targets a later release, the V3.0 signature should be used for all
        // platform releases prior to the targeted release. This test verifies a signing config
        // targeting SDK 10000 has a V3.0 block that targets through SDK 9999.
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig targetedSigner = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, 10000, lineage);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, targetedSigner);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(9999, result.getV3SchemeSigners().get(0).getMaxSdkVersion());
        assertV31SignerTargetsMinApiLevel(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME, 10000);
        assertEquals(1, result.getV31SchemeSigners().size());
        assertLineageContainsExpectedSigners(
                result.getV31SchemeSigners().get(0).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }


    @Test
    public void test31_twoTargetedSigningConfigs_twoV31Signers() throws Exception {
        // This test verifies multiple signing configs targeting T+ can be added to the V3.1
        // signing block.
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineageTargetU =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetT = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.T, lineageTargetT);
        ApkSigner.SignerConfig signerTargetU = getDefaultSignerConfigFromResources(
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.U, lineageTargetU);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, signerTargetT,
                signerTargetU);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(AndroidSdkVersion.Sv2, result.getV3SchemeSigners().get(0).getMaxSdkVersion());
        assertEquals(2, result.getV31SchemeSigners().size());
        assertV31SignerTargetsMinApiLevel(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.T);
        assertV31SignerTargetsMinApiLevel(result, THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.U);
        assertLineageContainsExpectedSigners(getV31SignerTargetingSdkVersion(result,
                        AndroidSdkVersion.T).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        assertLineageContainsExpectedSigners(getV31SignerTargetingSdkVersion(result,
                        AndroidSdkVersion.U).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void test31_threeTargetedSigningConfigs_threeV31Signers() throws Exception {
        // This test verifies multiple signing configs targeting T+ with modified capabilities
        // can be added to the V3.1 signing block.
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineageTargetU =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineageTarget10000 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_1_NO_CAPS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetT = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.T, lineageTargetT);
        ApkSigner.SignerConfig signerTargetU = getDefaultSignerConfigFromResources(
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.U,
                lineageTargetU);
        ApkSigner.SignerConfig signerTarget10000 = getDefaultSignerConfigFromResources(
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, 10000,
                lineageTarget10000);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, signerTargetT,
                signerTargetU, signerTarget10000);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(AndroidSdkVersion.Sv2, result.getV3SchemeSigners().get(0).getMaxSdkVersion());
        assertEquals(3, result.getV31SchemeSigners().size());
        assertV31SignerTargetsMinApiLevel(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.T);
        assertV31SignerTargetsMinApiLevel(result, THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.U);
        assertV31SignerTargetsMinApiLevel(result, THIRD_RSA_2048_SIGNER_RESOURCE_NAME, 10000);
        assertLineageContainsExpectedSignersWithCapabilities(getV31SignerTargetingSdkVersion(result,
                        AndroidSdkVersion.T).getSigningCertificateLineage(),
                new String[]{FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME},
                new SignerCapabilities[]{DEFAULT_CAPABILITIES, DEFAULT_CAPABILITIES});
        assertLineageContainsExpectedSignersWithCapabilities(getV31SignerTargetingSdkVersion(result,
                        AndroidSdkVersion.U).getSigningCertificateLineage(),
                new String[]{FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME, THIRD_RSA_2048_SIGNER_RESOURCE_NAME},
                new SignerCapabilities[]{DEFAULT_CAPABILITIES, DEFAULT_CAPABILITIES,
                        DEFAULT_CAPABILITIES});
        assertLineageContainsExpectedSignersWithCapabilities(getV31SignerTargetingSdkVersion(result,
                        10000).getSigningCertificateLineage(),
                new String[]{FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME, THIRD_RSA_2048_SIGNER_RESOURCE_NAME},
                new SignerCapabilities[]{NO_CAPABILITIES, DEFAULT_CAPABILITIES,
                        DEFAULT_CAPABILITIES});
    }

    @Test
    public void testV31_oneTargetedSigningConfigP_targetsP() throws Exception {
        // A single signing config can be specified targeting < T; this test verifies a single
        // config targeting P is written to the V3.0 signing block
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig targetedSigner = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.P, lineage);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, targetedSigner);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertFalse(result.isVerifiedUsingV31Scheme());
        assertEquals(1, result.getV3SchemeSigners().size());
        assertEquals(AndroidSdkVersion.P, result.getV3SchemeSigners().get(0).getMinSdkVersion());
        assertLineageContainsExpectedSigners(
                result.getV3SchemeSigners().get(0).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV31_oneTargetedSigningConfigS_targetsP() throws Exception {
        // A single signing config can be specified targeting < T, but the V3.0 signature scheme
        // does not have verified SDK targeting. If a signing config is specified to target < T and
        // > P, the targeted SDK version should be set to P to ensure it applies on all platform
        // releases that support the V3.0 signature scheme.
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig targetedSigner = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.S, lineage);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, targetedSigner);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertFalse(result.isVerifiedUsingV31Scheme());
        assertEquals(1, result.getV3SchemeSigners().size());
        assertEquals(AndroidSdkVersion.P, result.getV3SchemeSigners().get(0).getMinSdkVersion());
        assertLineageContainsExpectedSigners(
                result.getV3SchemeSigners().get(0).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV31_twoTargetedSigningConfigsTargetU_throwsException() throws Exception {
        // The V3.1 signature scheme does not support multiple targeted signers targeting the same
        // SDK version; this test ensures an Exception is thrown if the caller specifies multiple
        // signers targeting the same release.
        // Note, to support PQC signing where a PQC signer may target a later platform release, all
        // specified rotated signers that don't have an explicit targeted SDK version set will
        // default to the minimum SDK version for rotation, then during the signing, the PQC signer
        // will be updated with the first SDK version which supported the PQC scheme. Because of
        // this, the multiple signers need to target an SDK version other than the default for the
        // V3.1 scheme to hit the expected exception.
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage secondLineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetU = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.U, lineageTargetT);
        ApkSigner.SignerConfig secondSignerTargetU = getDefaultSignerConfigFromResources(
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.U,
                secondLineageTargetT);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, signerTargetU,
                secondSignerTargetU);

        assertThrows(IllegalStateException.class, () -> sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)));
    }

    @Test
    public void testV31_oneTargetedSignerUAndDefaultRotationMinSdkVersion_multipleV31Signers()
            throws Exception {
        // SDK targeted signing configs can be specified alongside the rotation-min-sdk-version
        // for the initial rotation. This test verifies when the initial rotation is specified with
        // the default value for rotation-min-sdk-version and a separate signing config targeting U,
        // the two signing configs are written as separate V3.1 signatures.
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineageTargetU =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig rotatedSigner = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetU = getDefaultSignerConfigFromResources(
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.U,
                lineageTargetU);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, rotatedSigner,
                signerTargetU);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setSigningCertificateLineage(lineage));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(AndroidSdkVersion.Sv2, result.getV3SchemeSigners().get(0).getMaxSdkVersion());
        assertEquals(2, result.getV31SchemeSigners().size());
        assertV31SignerTargetsMinApiLevel(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.T);
        assertV31SignerTargetsMinApiLevel(result, THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.U);
        assertLineageContainsExpectedSigners(getV31SignerTargetingSdkVersion(result,
                        AndroidSdkVersion.T).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        assertLineageContainsExpectedSigners(getV31SignerTargetingSdkVersion(result,
                        AndroidSdkVersion.U).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV31_oneTargetedSignerSAndRotationMinSdkVersionP_throwsException()
            throws Exception {
        // Since the v3.0 does not have verified targeted signing configs, any targeted SDK < T
        // will target P. If a signing config targets < T and the rotation-min-sdk-version targets
        // < T, then an exception should be thrown to prevent both signers from targeting P.
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineageTargetS =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig rotatedSigner = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetS = getDefaultSignerConfigFromResources(
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.S,
                lineageTargetS);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, rotatedSigner,
                signerTargetS);

        assertThrows(
                IllegalStateException.class,
                () ->
                        sign(
                                "original.apk",
                                new ApkSigner.Builder(signerConfigs)
                                        .setV1SigningEnabled(true)
                                        .setV2SigningEnabled(true)
                                        .setV3SigningEnabled(true)
                                        .setV4SigningEnabled(false)
                                        .setSigningCertificateLineage(lineage)
                                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)));
    }

    @Test
    public void testV31_twoTargetedSignerPAndS_throwsException() throws Exception {
        // Since the v3.0 does not have verified targeted signing configs, any targeted SDK < T
        // will target P. If two signing configs target < T, then an exception should be thrown to
        // prevent both signers from targeting P.
        SigningCertificateLineage lineageTargetP =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineageTargetS =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetP =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.P,
                        lineageTargetP);
        ApkSigner.SignerConfig signerTargetS = getDefaultSignerConfigFromResources(
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.S, lineageTargetS);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, signerTargetP,
                signerTargetS);

        assertThrows(IllegalStateException.class, () -> sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)));
    }

    @Test
    public void testV31_oneTargetedSignerTAndRotationMinSdkVersionP_rotationInV3andV31()
            throws Exception {
        // An initial rotation could target P with a separate signing config targeting T+; this
        // test verifies a rotation-min-sdk-version < T and a signing config targeting T results
        // in the initial rotation being written to the V3 signing block and the targeted signing
        // config written to the V3.1 block.
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig rotatedSigner =
                getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetT =
                getDefaultSignerConfigFromResources(
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.T,
                        lineageTargetT);
        List<ApkSigner.SignerConfig> signerConfigs =
                Arrays.asList(originalSigner, rotatedSigner, signerTargetT);

        File signedApk =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(signerConfigs)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true)
                                .setV4SigningEnabled(false)
                                .setSigningCertificateLineage(lineage)
                                .setMinSdkVersionForRotation(AndroidSdkVersion.P));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(AndroidSdkVersion.Sv2, result.getV3SchemeSigners().get(0).getMaxSdkVersion());
        assertEquals(1, result.getV31SchemeSigners().size());
        assertV31SignerTargetsMinApiLevel(result, THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.T);
        assertLineageContainsExpectedSigners(
                result.getV3SchemeSigners().get(0).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        assertLineageContainsExpectedSigners(getV31SignerTargetingSdkVersion(result,
                        AndroidSdkVersion.T).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV31_oneTargetedSignerTApkMinSdkT_oneV3Signer()
            throws Exception {
        // The V3.1 signature scheme was introduced in SDK version 33; an APK with 33 as its
        // minSdkVersion can only be installed on devices with v3.1 support. However the V3.1
        // signature scheme should only be used if there's a separate signing config in the V3.0
        // block. This test verifies a single signing config targeting an APK's minSdkVersion of
        // 33 is written to the V3.0 block.
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetT = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.T,
                lineageTargetT);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(signerTargetT);

        File signedApk = sign("original-minSdk33.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertFalse(result.isVerifiedUsingV31Scheme());
        assertLineageContainsExpectedSigners(
                result.getV3SchemeSigners().get(0).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV31_oneTargetedSignerTApkMinSdkSv2_throwsException()
            throws Exception {
        // When a signing config targeting T+ is specified for an APK with a minSdkVersion < T,
        // the original signer (or another config targeting the minSdkVersion), must be specified
        // to ensure the APK can be installed on all supported platform releases. If a signer is
        // not provided for the minimum SDK version, then an Exception should be thrown.
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetT = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.T,
                lineageTargetT);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(signerTargetT);

        assertThrows(IllegalArgumentException.class, () -> sign("original-minSdk32.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)));
    }

    @Test
    public void testV31_twoTargetedSignersSv2AndTApkMinSdkSv2_v3AndV31Signed()
            throws Exception {
        // V3.0 does not support verified SDK targeting, so a signing config targeting SDK > P and
        // < T will be applied to P in the V3.0 signing block. If an app's minSdkVersion > P, then
        // the app should still successfully sign and verify with one of the signers targeting the
        // APK's minSdkVersion.
        SigningCertificateLineage lineageTargetSv2 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetSv2 =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.Sv2,
                        lineageTargetSv2);
        ApkSigner.SignerConfig signerTargetT =
                getDefaultSignerConfigFromResources(
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.T,
                        lineageTargetT);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(signerTargetSv2, signerTargetT);

        File signedApk =
                sign(
                        "original-minSdk32.apk",
                        new ApkSigner.Builder(signerConfigs)
                                .setV1SigningEnabled(false)
                                .setV2SigningEnabled(false)
                                .setV3SigningEnabled(true)
                                .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(1, result.getV31SchemeSigners().size());
        assertV31SignerTargetsMinApiLevel(
                result, THIRD_RSA_2048_SIGNER_RESOURCE_NAME, AndroidSdkVersion.T);
        assertLineageContainsExpectedSigners(
                result.getV3SchemeSigners().get(0).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        assertLineageContainsExpectedSigners(
                getV31SignerTargetingSdkVersion(result, AndroidSdkVersion.T)
                        .getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV31_twoTargetedSignersTAndUApkMinSdkT_v3AndV31Signed()
            throws Exception {
        // A V3.0 block is always required before a V3.1 block can be written to the APK's signing
        // block. If an APK targets T (the first release with support for V3.1), and has two
        // targeted signers, the signer targeting T should be written to the V3.0 block and the
        // signer targeting a later release should be written to the V3.1 block.
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineageTargetU =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetT =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.T,
                        lineageTargetT);
        ApkSigner.SignerConfig signerTargetU =
                getDefaultSignerConfigFromResources(
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.U,
                        lineageTargetU);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(signerTargetT, signerTargetU);

        File signedApk =
                sign(
                        "original-minSdk33.apk",
                        new ApkSigner.Builder(signerConfigs)
                                .setV1SigningEnabled(false)
                                .setV2SigningEnabled(false)
                                .setV3SigningEnabled(true)
                                .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(1, result.getV3SchemeSigners().size());
        assertEquals(1, result.getV31SchemeSigners().size());
        assertV31SignerTargetsMinApiLevel(
                result, THIRD_RSA_2048_SIGNER_RESOURCE_NAME, AndroidSdkVersion.U);
        assertLineageContainsExpectedSigners(
                result.getV3SchemeSigners().get(0).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        assertLineageContainsExpectedSigners(
                getV31SignerTargetingSdkVersion(result, AndroidSdkVersion.U)
                        .getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV31_twoTargetedSignersTAndUWithTruncatedLineage_v3AndV31Signed()
            throws Exception {
        // The V3.1 signature scheme allows different lineages to be specified for each targeted
        // signing config as long as all the lineages can be merged to form a common lineage. A
        // signing lineage with signers A -> B -> C could be truncated to only signer C in a
        // targeted signing config.
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetT = getDefaultSignerConfigFromResources(
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.T, lineage);
        // Manually instantiate this signer instance to make use of the Builder's setMinSdkVersion.
        ApkSigner.SignerConfig signerTargetU =
                new ApkSigner.SignerConfig.Builder(
                                signerTargetT.getName(),
                                signerTargetT.getKeyConfig(),
                                signerTargetT.getCertificates())
                        .setMinSdkVersion(AndroidSdkVersion.U)
                        .build();
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(signerTargetT, signerTargetU);

        File signedApk = sign("original-minSdk33.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(1, result.getV3SchemeSigners().size());
        assertEquals(1, result.getV31SchemeSigners().size());
        assertV31SignerTargetsMinApiLevel(result, THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.U);
        assertLineageContainsExpectedSigners(
                result.getV3SchemeSigners().get(0).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
        assertNull(getV31SignerTargetingSdkVersion(result,
                AndroidSdkVersion.U).getSigningCertificateLineage());
    }

    @Test
    public void testV31_twoTargetedSignersTAndUWithSignerNotInLineage_throwsException()
            throws Exception {
        // While the V3.1 signature scheme allows a targeted signing config to omit a lineage,
        // this can only be used if a previous targeted signer has specified a lineage that
        // includes the new signer without a lineage. If an independent signer is specified
        // that is not in the common lineage, an Exception should be thrown.
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetT = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.T, lineage);
        ApkSigner.SignerConfig signerTargetU = getDefaultSignerConfigFromResources(
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.U, null);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(signerTargetT, signerTargetU);

        assertThrows(IllegalStateException.class, () -> sign("original-minSdk33.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)));
    }

    @Test
    public void testV31_twoTargetedSignersSeparateLineages_throwsException() throws Exception {
        // When multiple SDK targeted signers are specified, the lineage for each signer must
        // be part of a common lineage; if any of the targeted signers has a lineage that diverges
        // from the common lineage, then an Exception should be thrown.
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_EC_P256_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineageTargetU =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                EC_P256_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetT = getDefaultSignerConfigFromResources(
                EC_P256_2_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.T, lineageTargetT);
        ApkSigner.SignerConfig signerTargetU = getDefaultSignerConfigFromResources(
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.U, lineageTargetU);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, signerTargetT,
                signerTargetU);

        assertThrows(IllegalStateException.class, () -> sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)));
    }

    @Test
    public void testV31_targetedSignerTAndRotationMinSdkVersionPSeparateLineages_throwsException()
            throws Exception {
        // When one or more SDK targeted signers are specified with the initial rotation using
        // rotation-min-sdk-version, the lineage for each signer must be part of a common lineage;
        // if any of the targeted signers has a lineage that diverges from the common lineage,
        // then an Exception should be thrown.
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_EC_P256_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                EC_P256_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig rotatedSigner = getDefaultSignerConfigFromResources(
                EC_P256_2_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetT = getDefaultSignerConfigFromResources(
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.U, lineageTargetT);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, rotatedSigner,
                signerTargetT);

        assertThrows(IllegalStateException.class, () -> sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(false)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setSigningCertificateLineage(lineage)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)));
    }

    @Test
    public void testV31_targetedSignerWithSignerNotInLineage_throwsException()
            throws Exception {
        // When a targeted signer is created with a lineage, the signer must be in the provided
        // lineage otherwise an Exception should be thrown.
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_EC_P256_2_SIGNERS_RESOURCE_NAME);

        assertThrows(IllegalArgumentException.class, () ->
                getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false,
                        AndroidSdkVersion.T, lineageTargetT));
    }

    @Test
    public void testV31_targetedSignerTCertNotLastInLineage_truncatesLineage() throws Exception {
        // Previously when a rotation signing config was provided with a lineage that did not
        // contain the signer as the last node, the lineage was truncated to the signer's position.
        // This test verifies a targeted signing config specified with a lineage containing signers
        // later than the current signer will be truncated to the provided signer.
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetT = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.T, lineageTargetT);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, signerTargetT);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(1, result.getV3SchemeSigners().size());
        assertEquals(1, result.getV31SchemeSigners().size());
        assertV31SignerTargetsMinApiLevel(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.T);
        assertLineageContainsExpectedSigners(
                result.getV31SchemeSigners().get(0).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV31_targetedSignerTAndUSubLineages_signsWithExpectedLineages()
            throws Exception {
        // Since the V3.1 signature scheme supports targeted signing configs with separate lineages
        // as long as the lineages can be merged into a common lineage, this test verifies two
        // targeted signing configs with lineages A -> B and B -> C can be used to sign an APK
        // and that each signer from a verification has the expected lineage.
        SigningCertificateLineage lineageTargetT =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineageTargetU =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_2_3_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetT = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.T, lineageTargetT);
        ApkSigner.SignerConfig signerTargetU = getDefaultSignerConfigFromResources(
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.U, lineageTargetU);
        ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(originalSigner, signerTargetT,
                signerTargetU);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertTrue(result.isVerifiedUsingV31Scheme());
        assertEquals(1, result.getV3SchemeSigners().size());
        assertEquals(2, result.getV31SchemeSigners().size());
        assertV31SignerTargetsMinApiLevel(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.T);
        assertV31SignerTargetsMinApiLevel(result, THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                AndroidSdkVersion.U);
        assertLineageContainsExpectedSigners(getV31SignerTargetingSdkVersion(result,
                        AndroidSdkVersion.T).getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        assertLineageContainsExpectedSigners(getV31SignerTargetingSdkVersion(result,
                        AndroidSdkVersion.U).getSigningCertificateLineage(),
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
        assertLineageContainsExpectedSigners(result.getSigningCertificateLineage(),
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV31_targetedSignerPNoOriginalSigner_throwsException() throws Exception {
        // Targeted signing configs can only target Android P and later since this was the initial
        // release that added support for V3. This test verifies if a signing config with a lineage
        // targeting P is provided without an original signer, an Exception is thrown to indicate
        // the original signer is required for the V1 and V2 signature schemes.
        SigningCertificateLineage lineageTargetP =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig signerTargetP = getDefaultSignerConfigFromResources(
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.P, lineageTargetP);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(signerTargetP);

        assertThrows(IllegalArgumentException.class, () -> sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)));
    }

    @Test
    public void testV31_targetedSignerPOriginalSigner_signed() throws Exception {
        // While SDK targeted signing configs are intended to target later platform releases for
        // rotation, it is possible for a signer to target P with the original signing key. Without
        // a lineage, the signer will treat this as the original signing key and can use it to sign
        // the V1 and V2 blocks as well.
        ApkSigner.SignerConfig signerTargetP = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME, false, AndroidSdkVersion.P, null);
        List<ApkSigner.SignerConfig> signerConfigs = Arrays.asList(signerTargetP);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(signerConfigs)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertVerified(result);
        assertVerificationWarning(result, null);
        assertTrue(result.isVerifiedUsingV3Scheme());
        assertFalse(result.isVerifiedUsingV31Scheme());
    }

    @Test
    public void testV4_precomputedLeafHashesOnlyUsedForSignedApk() throws Exception {
        // With v4 signing enabled, DefaultApkSignerEngine computes the v4 Merkle tree leaves along
        // with the v2 digests. The v4 tree must match the one computed from scratch, both for the
        // APK the engine signed and for an APK with a different v2 signature.
        PrivateKey privateKey = Resources.toPrivateKey(
                ApkSignerTest.class, FIRST_RSA_2048_SIGNER_RESOURCE_NAME + ".pk8");
        List<X509Certificate> certs = Resources.toCertificateChain(
                ApkSignerTest.class, FIRST_RSA_2048_SIGNER_RESOURCE_NAME + ".x509.pem");
        DefaultApkSignerEngine engine =
                new DefaultApkSignerEngine.Builder(
                                Collections.singletonList(
                                        new DefaultApkSignerEngine.SignerConfig.Builder(
                                                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                                                        new KeyConfig.Jca(privateKey),
                                                        certs)
                                                .build()),
                                AndroidSdkVersion.N)
                        .setV1SigningEnabled(false)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(true)
                        .build();
        File signedApk = mTemporaryFolder.newFile();
        new ApkSigner.Builder(engine)
                .setInputApk(DataSources.asDataSource(
                        ByteBuffer.wrap(Resources.toByteArray(getClass(), "original.apk"))))
                .setOutputApk(signedApk)
                .build()
                .sign();
        File otherApk = sign("golden-aligned-in.apk",
                new ApkSigner.Builder(Collections.singletonList(
                                getDefaultSignerConfigFromResources(
                                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME)))
                        .setV1SigningEnabled(false)
                        .setV3SigningEnabled(false)
                        .setV4SigningEnabled(false));

        for (File apk : new File[] {signedApk, otherApk}) {
            try (RandomAccessFile apkFile = new RandomAccessFile(apk, "r")) {
                DataSource apkContent = DataSources.asDataSource(apkFile);
                byte[] tree = engine.produceV4Signature(apkContent, new ByteArrayOutputStream());
                assertArrayEquals(
                        ApkSigningBlockUtils.computeChunkVerityTreeAndDigest(
                                        RunnablesExecutor.SINGLE_THREADED, apkContent, null)
                                .tree,
                        tree);
            }
        }
    }

    @Test
    public void testV4_rotationMinSdkVersionLessThanT_signatureOnlyHasRotatedSigner()
            throws Exception {
        // To support SDK version targeting in the v3.1 signature scheme, apksig added a
        // rotation-min-sdk-version option to allow the caller to specify the level from which
        // the rotated signer should be used. A value less than T should result in a single
        // rotated signer in the V3 block (along with the corresponding lineage), and the V4
        // signature should use this signer.
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.P)
                        .setSigningCertificateLineage(lineage));
        ApkVerifier.Result result = verify(signedApk, null);

        assertResultContainsV4Signers(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void testV32_originalSignerAndHybridBlock_signed() throws Exception {
        // The new hybrid block allows a developer to begin the transition to PQC signing with a
        // hybrid block that protects the APK with both the established classical signature
        // algorithms along with the newly standardized ML-DSA PQC algorithm. This test verifies
        // an APK can be signed with the new hybrid signing config.
        // This test will also verify that the V3.2 signers target the SDK version of the platform
        // release that introduced support for the V3.2 signature scheme; during development, this
        // was set to the previously released platform's SDK version with the dev attribute to allow
        // the block to target the development platform release, but after the SDK finalization, it
        // can now target the new SDK version of the platform.
        // TODO(b/462818872): Switch to the Bouncy Castle provider when the tree is updated with
        // a new version that supports ML-DSA.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkSigner.SignerConfig originalSigner = getDefaultSignerConfigFromResources(
                    FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
            SigningCertificateLineage hybridClassicalLineage =
                    Resources.toSigningCertificateLineage(
                            ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
            ApkSigner.SignerConfig hybridClassicalSigner = getDefaultSignerConfigFromResources(
                    SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false,
                    V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT, hybridClassicalLineage);
            SigningCertificateLineage hybridPqcLineage = Resources.toSigningCertificateLineage(
                    ApkSignerTest.class, LINEAGE_RSA_ML_DSA_2_SIGNERS_RESOURCE_NAME);
            ApkSigner.SignerConfig hybridPqcSigner = getDefaultSignerConfigFromResources(
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME, false,
                    V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT, hybridPqcLineage);
            ApkSigner.HybridSignerConfig hybridSignerConfig =
                    new ApkSigner.HybridSignerConfig.Builder()
                            .setClassicalSignerConfig(hybridClassicalSigner)
                            .setPqcSignerConfig(hybridPqcSigner)
                            .build();

            File signedApk = sign("original.apk",
                    new ApkSigner.Builder(List.of(originalSigner))
                            .setV1SigningEnabled(true)
                            .setV2SigningEnabled(true)
                            .setV3SigningEnabled(true)
                            .setHybridSignerConfig(hybridSignerConfig));
            ApkVerifier.Result result = verify(signedApk, null);

            assertVerified(result);
            assertResultContainsV32SignersTargetingSdkVersion(
                    result,
                    V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                    SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            assertResultContainsSigners(result, FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void testV32_originalHybridAndRotatedBlocks_signed() throws Exception {
        // The hybrid block is intended to allow a developer to transition to a single PQC signing
        // config; to do this, the hybrid block will target a range of platform releases, then the
        // single signer will target all subsequent releases. This test verifies that an APK can
        // be signed with an original signing key, a hybrid block, and a rotated key intended to
        // be used after the platform releases targeted by the hybrid block. Since the platform
        // just introduced support for the hybrid signature scheme at the time of this writing,
        // this test will use SDK version numbers instead of Android release letters. Also, since
        // the platform does not yet support a single PQC signing config, this test uses a new
        // classical key as the single signer config after the hybrid block.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkSigner.SignerConfig originalSigner =
                    getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
            SigningCertificateLineage hybridClassicalLineage =
                    Resources.toSigningCertificateLineage(
                            ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
            ApkSigner.SignerConfig hybridClassicalSigner =
                    getDefaultSignerConfigFromResources(
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            false,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                            hybridClassicalLineage);
            SigningCertificateLineage hybridPqcLineage =
                    Resources.toSigningCertificateLineage(
                            ApkSignerTest.class, LINEAGE_RSA_ML_DSA_2_SIGNERS_RESOURCE_NAME);
            ApkSigner.SignerConfig hybridPqcSigner =
                    getDefaultSignerConfigFromResources(
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                            false,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                            hybridPqcLineage);
            ApkSigner.HybridSignerConfig hybridSignerConfig =
                    new ApkSigner.HybridSignerConfig.Builder()
                            .setClassicalSignerConfig(hybridClassicalSigner)
                            .setPqcSignerConfig(hybridPqcSigner)
                            .setMaxSdkVersion(38)
                            .build();
            SigningCertificateLineage rotatedClassicalLineage =
                    Resources.toSigningCertificateLineage(
                            ApkSignerTest.class,
                            LINEAGE_RSA_RSA_ML_DSA_RSA_3_SIGNERS_RESOURCE_NAME);
            ApkSigner.SignerConfig rotatedClassicalSigner =
                    getDefaultSignerConfigFromResources(
                            THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                            false,
                            39,
                            rotatedClassicalLineage);

            File signedApk =
                    sign(
                            "original.apk",
                            new ApkSigner.Builder(List.of(originalSigner, rotatedClassicalSigner))
                                    .setV1SigningEnabled(true)
                                    .setV2SigningEnabled(true)
                                    .setV3SigningEnabled(true)
                                    .setV4SigningEnabled(false)
                                    .setHybridSignerConfig(hybridSignerConfig));
            ApkVerifier.Result result = verify(signedApk, null);

            assertVerified(result);
            assertResultContainsV32SignersTargetingSdkVersion(
                    result,
                    V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                    SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            assertResultContainsSigners(
                    result,
                    true,
                    FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                    THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void testV32_onlyHybridBlock_minSdkVersion37_signed() throws Exception {
        // The v3.2 hybrid block is supported starting from SDK version 37. While it is not
        // recommended, an APK with a minSdkVersion of 37 or later could be signed with only the
        // v3.2 signature scheme and pass signature verification on all supported devices. This test
        // verifies that a hybrid only signing config is support for a minSdkVersion 37 APK.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkSigner.SignerConfig classicalSigner =
                    getDefaultSignerConfigFromResources(
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            false,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                            null);
            ApkSigner.SignerConfig pqcSigner =
                    getDefaultSignerConfigFromResources(
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                            false,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                            null);
            ApkSigner.HybridSignerConfig hybridSignerConfig =
                    new ApkSigner.HybridSignerConfig.Builder()
                            .setClassicalSignerConfig(classicalSigner)
                            .setPqcSignerConfig(pqcSigner)
                            .build();

            File signedApk =
                    sign(
                            "original.apk",
                            new ApkSigner.Builder(List.of())
                                    .setMinSdkVersion(V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT)
                                    .setV1SigningEnabled(false)
                                    .setV2SigningEnabled(false)
                                    .setV3SigningEnabled(true)
                                    .setV4SigningEnabled(false)
                                    .setHybridSignerConfig(hybridSignerConfig));
            ApkVerifier.Result result =
                    verify(signedApk, V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT);

            assertVerified(result);
            assertTrue(result.isVerifiedUsingV32Scheme());
            assertFalse(result.isVerifiedUsingV3Scheme());
            assertFalse(result.isVerifiedUsingV31Scheme());
            assertFalse(result.isVerifiedUsingV2Scheme());
            assertFalse(result.isVerifiedUsingV1Scheme());
            assertEquals(1, result.getSignerCertificates().size());
            assertEquals(pqcSigner.getCertificates().get(0), result.getSignerCertificates().get(0));
            assertResultContainsV32SignersTargetingSdkVersion(
                    result,
                    V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                    SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    @Ignore("b/462818872: Restore when BC provider in tree supports ML-DSA")
    public void testV32_onlyHybridBlock_minSdkBelow37_throwsException() throws Exception {
        // Similar to the test above, if an APK's minSdkVersion is less than 37, it will require a
        // single singer config to be used in a previous signature scheme. This test verifies that
        // an APK with a minSdkVersion < 37 fails the signing request if the caller only provided
        // a hybrid signing config.
        Provider conscryptProvider = new org.conscrypt.OpenSSLProvider();
        Security.addProvider(conscryptProvider);
        try {
            ApkSigner.SignerConfig classicalSigner =
                    getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
            ApkSigner.SignerConfig pqcSigner =
                    getDefaultSignerConfigFromResources(ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
            ApkSigner.HybridSignerConfig hybridSignerConfig =
                    new ApkSigner.HybridSignerConfig.Builder()
                            .setClassicalSignerConfig(classicalSigner)
                            .setPqcSignerConfig(pqcSigner)
                            .build();

            assertThrows(
                    IllegalArgumentException.class,
                    () ->
                            new ApkSigner.Builder(List.of())
                                    .setMinSdkVersion(36)
                                    .setHybridSignerConfig(hybridSignerConfig)
                                    .build());
            assertThrows(
                    IllegalArgumentException.class,
                    () ->
                            sign(
                                    "original.apk",
                                    new ApkSigner.Builder(List.of())
                                            .setHybridSignerConfig(hybridSignerConfig)));
        } finally {
            Security.removeProvider(conscryptProvider.getName());
        }
    }

    @Test
    public void testV4_rotationMinSdkVersionT_signatureHasOrigAndRotatedKey() throws Exception {
        // When an APK is signed with a rotated key and the rotation-min-sdk-version X is set to T+,
        // a V3.1 block will be signed with the rotated signing key targeting X and later, and
        // a V3.0 block will be signed with the original signing key targeting P - X-1. The
        // V4 signature should contain both the original signing key and the rotated signing
        // key; this ensures if an APK is installed on a device running an SDK version less than X,
        // the V4 signature will be verified using the original signing key which will be the only
        // signing key visible to the platform.
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        getDefaultSignerConfigFromResources(SECOND_RSA_2048_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.T)
                        .setSigningCertificateLineage(lineage));
        ApkVerifier.Result result = verify(signedApk, null);

        assertResultContainsV4Signers(result, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV41_rotationWithDifferentDigestAlgos_v41UsesCorrectDigest() throws Exception {
        // When signing an APK, the digest algorithm is determined by the number of bits in the
        // signing key to ensure the digest is not weaker than the key. If an original signing key
        // meets the requirements for the CHUNKED_SHA256 digest and the rotated signing key
        // meets the requirements for CHUNKED_SHA512, then the v3.0 and v3.1 signing blocks will
        // use different digests. The v4.1 signature must use the content digest from the v3.1
        // block since that's the digest that will be used to verify the v4.1 signature on all
        // platform versions that support the v3.1 signer.
        List<ApkSigner.SignerConfig> rsa2048SignerConfigWithLineage =
                Arrays.asList(
                        getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME),
                        getDefaultSignerConfigFromResources(FIRST_RSA_4096_SIGNER_RESOURCE_NAME));
        SigningCertificateLineage lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_TO_RSA_4096_RESOURCE_NAME);

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfigWithLineage)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(true)
                        .setMinSdkVersionForRotation(AndroidSdkVersion.T)
                        .setSigningCertificateLineage(lineage));
        ApkVerifier.Result result = verify(signedApk, null);

        assertResultContainsV4Signers(result, FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                FIRST_RSA_4096_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void testV4_certificateChainInSignerConfig_v4UsesCurrentSigner() throws Exception {
        // The APK SignerConfig supports a certificate chain as input; this chain represents the
        // current signing certificate, the previous issuer of this certificate, and any previous
        // issuers back to the root. As long as the current signer for the SignerConfig is
        // specified as the first certificate, all of the certificates in the chain should be
        // stored in the length-prefixed sequence of X.509 certificates. To remain consistent
        // with SigningConfigs for previous signature schemes, the V4 signature scheme should also
        // accept SigningConfigs with a certificate chain; while the entire chain will not be
        // stored in the V4 signature, this will allow SignerConfig instances with certificate
        // chains to be used across all signature schemes. For more details about the certificate
        // chain in the V3 signature block, see
        // https://source.android.com/docs/security/features/apksigning/v3#format
        List<ApkSigner.SignerConfig> rsa2048SignerConfig = Arrays.asList(
                getDefaultSignerConfigFromResources(
                        FIRST_AND_SECOND_RSA_2048_SIGNER_RESOURCE_NAME));

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(rsa2048SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(true));
        ApkVerifier.Result result = verify(signedApk, null);

        assertResultContainsV4Signers(result, SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    @Test
    public void
    testSourceStampTimestamp_signWithSourceStampAndTimestampDefault_validTimestampValue()
            throws Exception {
        // Source stamps should include a timestamp attribute with the epoch time the stamp block
        // was signed. This test verifies a standard signing with a source stamp includes a valid
        // value for the source stamp timestamp attribute by default.
        ApkSigner.SignerConfig rsa2048SignerConfig = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        List<ApkSigner.SignerConfig> ecP256SignerConfig = Collections.singletonList(
                getDefaultSignerConfigFromResources(EC_P256_SIGNER_RESOURCE_NAME));

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(ecP256SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setSourceStampSignerConfig(rsa2048SignerConfig));
        ApkVerifier.Result result = verify(signedApk, null);

        assertSourceStampVerified(signedApk, result);
        long timestamp = result.getSourceStampInfo().getTimestampEpochSeconds();
        assertTrue("Invalid source stamp timestamp value: " + timestamp, timestamp > 0);
    }

    @Test
    public void
    testSourceStampTimestamp_signWithSourceStampAndTimestampEnabled_validTimestampValue()
            throws Exception {
        // Similar to above, this test verifies a valid timestamp value is written to the
        // attribute when the caller explicitly requests to enable the source stamp timestamp.
        ApkSigner.SignerConfig rsa2048SignerConfig = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        List<ApkSigner.SignerConfig> ecP256SignerConfig = Collections.singletonList(
                getDefaultSignerConfigFromResources(EC_P256_SIGNER_RESOURCE_NAME));

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(ecP256SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setSourceStampSignerConfig(rsa2048SignerConfig)
                        .setSourceStampTimestampEnabled(true));
        ApkVerifier.Result result = verify(signedApk, null);

        assertSourceStampVerified(signedApk, result);
        long timestamp = result.getSourceStampInfo().getTimestampEpochSeconds();
        assertTrue("Invalid source stamp timestamp value: " + timestamp, timestamp > 0);
    }

    @Test
    public void
    testSourceStampTimestamp_signWithSourceStampAndTimestampDisabled_defaultTimestampValue()
            throws Exception {
        // While source stamps should include a timestamp attribute indicating the time at which
        // the stamp was signed, this can cause problems for reproducible builds. The
        // ApkSigner.Builder#setSourceStampTimestampEnabled API allows the caller to specify
        // whether the timestamp attribute should be written; this test verifies no timestamp is
        // written to the source stamp if this API is used to disable the timestamp.
        ApkSigner.SignerConfig rsa2048SignerConfig = getDefaultSignerConfigFromResources(
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        List<ApkSigner.SignerConfig> ecP256SignerConfig = Collections.singletonList(
                getDefaultSignerConfigFromResources(EC_P256_SIGNER_RESOURCE_NAME));

        File signedApk = sign("original.apk",
                new ApkSigner.Builder(ecP256SignerConfig)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(false)
                        .setSourceStampSignerConfig(rsa2048SignerConfig)
                        .setSourceStampTimestampEnabled(false));
        ApkVerifier.Result result = verify(signedApk, null);

        assertSourceStampVerified(signedApk, result);
        long timestamp = result.getSourceStampInfo().getTimestampEpochSeconds();
        assertEquals(0, timestamp);
    }

    private static void verifyV42RecordSignature(
            long fileSize,
            V4Signature.HashingInfo hashingInfo,
            V4Signature.SigningInfo record,
            byte[] entryPrefixBytes)
            throws Exception {
        SignatureAlgorithm sigAlg = SignatureAlgorithm.findById(record.signatureAlgorithmId);
        assertNotNull(
                "Unknown signatureAlgorithmId: 0x"
                        + Integer.toHexString(record.signatureAlgorithmId),
                sigAlg);
        String jcaAlg = sigAlg.getJcaSignatureAlgorithmAndParams().getFirst();
        java.security.spec.AlgorithmParameterSpec jcaParams =
                sigAlg.getJcaSignatureAlgorithmAndParams().getSecond();
        java.security.cert.CertificateFactory certFactory =
                java.security.cert.CertificateFactory.getInstance("X.509");
        X509Certificate cert =
                (X509Certificate)
                        certFactory.generateCertificate(
                                new java.io.ByteArrayInputStream(record.certificate));

        byte[] signedDataV42 =
                V4Signature.getSignedDataV42(fileSize, hashingInfo, record, entryPrefixBytes);
        Signature sig = Signature.getInstance(jcaAlg);
        sig.initVerify(cert.getPublicKey());
        if (jcaParams != null) {
            sig.setParameter(jcaParams);
        }
        sig.update(signedDataV42);
        assertTrue(
                "V4.2 signature failed to verify over getSignedDataV42",
                sig.verify(record.signature));

        byte[] legacySignedData = V4Signature.getSignedData(fileSize, hashingInfo, record);
        Signature legacySig = Signature.getInstance(jcaAlg);
        legacySig.initVerify(cert.getPublicKey());
        if (jcaParams != null) {
            legacySig.setParameter(jcaParams);
        }
        legacySig.update(legacySignedData);
        assertFalse(
                "V4.2 signature must not verify over legacy getSignedData",
                legacySig.verify(record.signature));
    }

    @Test
    public void testV42_hybridAndV30Classical_emitsLegacyHeaderAndV42ExtensionEntry()
            throws Exception {
        Provider addedProvider = ApkSigTestUtils.installMlDsaProviderIfNeeded();
        try {
            assumeTrue("ML-DSA not available", ApkSigTestUtils.isMlDsaSupported());
            ApkSigner.SignerConfig originalSigner =
                    getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
            SigningCertificateLineage hybridClassicalLineage =
                    Resources.toSigningCertificateLineage(
                            ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
            ApkSigner.SignerConfig hybridClassicalSigner =
                    getDefaultSignerConfigFromResources(
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            false,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                            hybridClassicalLineage);
            SigningCertificateLineage hybridPqcLineage =
                    Resources.toSigningCertificateLineage(
                            ApkSignerTest.class, LINEAGE_RSA_ML_DSA_2_SIGNERS_RESOURCE_NAME);
            ApkSigner.SignerConfig hybridPqcSigner =
                    getDefaultSignerConfigFromResources(
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                            false,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                            hybridPqcLineage);
            ApkSigner.HybridSignerConfig hybridSignerConfig =
                    new ApkSigner.HybridSignerConfig.Builder()
                            .setClassicalSignerConfig(hybridClassicalSigner)
                            .setPqcSignerConfig(hybridPqcSigner)
                            .setMaxSdkVersion(38)
                            .build();

            File signedApk = mTemporaryFolder.newFile();
            File idsigFile = new File(signedApk.getCanonicalPath() + ".idsig");
            DataSource in =
                    DataSources.asDataSource(
                            ByteBuffer.wrap(Resources.toByteArray(getClass(), "original.apk")));
            ApkSigner apkSigner =
                    new ApkSigner.Builder(List.of(originalSigner))
                            .setInputApk(in)
                            .setOutputApk(signedApk)
                            .setV4SignatureOutputFile(idsigFile)
                            .setV4ErrorReportingEnabled(true)
                            .setV1SigningEnabled(true)
                            .setV2SigningEnabled(true)
                            .setV3SigningEnabled(true)
                            .setV4SigningEnabled(true)
                            .setHybridSignerConfig(hybridSignerConfig)
                            .build();
            apkSigner.sign();

            List<String> warnings = apkSigner.getWarnings();
            assertFalse("Expected SDK 37 warning when hybrid targets SDK 37", warnings.isEmpty());
            assertTrue(warnings.get(0).contains("SDK 37"));

            try (RandomAccessFile idsigRaf = new RandomAccessFile(idsigFile, "r")) {
                DataSource idsigDs = DataSources.asDataSource(idsigRaf);
                Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
                V4Signature v4Sig = headerPair.getFirst();
                long verityTreeEnd = headerPair.getSecond();
                assertTrue(verityTreeEnd > 0 && verityTreeEnd < idsigDs.size());

                V4Signature.HashingInfo hashingInfo =
                        V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
                V4Signature.SigningInfos signingInfos =
                        V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
                assertEquals(0, signingInfos.signingInfoBlocks.length);
                assertArrayEquals(
                        originalSigner.getCertificates().get(0).getEncoded(),
                        signingInfos.signingInfo.certificate);

                V4ExtensionRegion.ParseResult extResult =
                        V4ExtensionRegion.parse(idsigDs, verityTreeEnd);
                assertTrue(
                        "Expected extension region present, got: " + extResult.absentReason,
                        extResult.isPresent());
                assertEquals(1, extResult.entries.size());

                assertTrue(extResult.entries.get(0) instanceof V4ExtensionRegion.EntryV1);
                V4ExtensionRegion.EntryV1 entry =
                        (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
                assertEquals(V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID, entry.blockId);
                assertEquals(V4ExtensionRegion.ENTRY_VERSION_1, entry.entryVersion);
                assertEquals(V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT, entry.minSdkVersion);
                assertEquals(38, entry.maxSdkVersion);
                assertEquals(2, entry.signingInfos.size());

                V4Signature.SigningInfo classicalRecord = entry.signingInfos.get(0);
                V4Signature.SigningInfo pqcRecord = entry.signingInfos.get(1);
                assertEquals(32, classicalRecord.apkDigest.length);
                assertEquals(64, pqcRecord.apkDigest.length);
                assertEquals(0, classicalRecord.additionalData.length);
                assertEquals(0, pqcRecord.additionalData.length);
                assertArrayEquals(
                        hybridClassicalSigner.getCertificates().get(0).getEncoded(),
                        classicalRecord.certificate);
                assertArrayEquals(
                        hybridPqcSigner.getCertificates().get(0).getEncoded(),
                        pqcRecord.certificate);

                // Compare each record's apkDigest byte-for-byte against the parsed V3.2 signer
                // digests in the signed APK.
                try (RandomAccessFile apkRaf = new RandomAccessFile(signedApk, "r")) {
                    DataSource apkDs = DataSources.asDataSource(apkRaf);
                    com.android.apksig.internal.apk.v4.V4SchemeSigner.HybridDigests
                            expectedDigests =
                                    com.android.apksig.internal.apk.v4.V4SchemeSigner
                                            .getV32SignerDigests(
                                                    apkDs, ApkUtils.findZipSections(apkDs));
                    assertArrayEquals(expectedDigests.classicalDigest, classicalRecord.apkDigest);
                    assertArrayEquals(expectedDigests.pqcDigest, pqcRecord.apkDigest);
                }

                verifyV42RecordSignature(
                        signedApk.length(), hashingInfo, classicalRecord, entry.encodePrefix());
                verifyV42RecordSignature(
                        signedApk.length(), hashingInfo, pqcRecord, entry.encodePrefix());
            }

            ApkVerifier.Result verifyResult = verify(signedApk, null);
            assertVerified(verifyResult);
            assertTrue(verifyResult.isVerifiedUsingV4Scheme());
            assertTrue(verifyResult.isVerifiedUsingV42ExtensionRegion());
            assertFalse(verifyResult.isV4DefaultSignerPlaceholder());
            assertResultContainsV4Signers(
                    verifyResult,
                    FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                    SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
        } finally {
            if (addedProvider != null) {
                Security.removeProvider(addedProvider.getName());
            }
        }
    }

    @Test
    public void testV42_hybridOnly_emitsPlaceholderDefaultSignerAndV42ExtensionEntry()
            throws Exception {
        Provider addedProvider = ApkSigTestUtils.installMlDsaProviderIfNeeded();
        try {
            assumeTrue("ML-DSA not available", ApkSigTestUtils.isMlDsaSupported());
            ApkSigner.SignerConfig classicalSigner =
                    getDefaultSignerConfigFromResources(
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            false,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                            null);
            ApkSigner.SignerConfig pqcSigner =
                    getDefaultSignerConfigFromResources(
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                            false,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                            null);
            ApkSigner.HybridSignerConfig hybridSignerConfig =
                    new ApkSigner.HybridSignerConfig.Builder()
                            .setClassicalSignerConfig(classicalSigner)
                            .setPqcSignerConfig(pqcSigner)
                            .build();

            File signedApk =
                    sign(
                            "original.apk",
                            new ApkSigner.Builder(List.of())
                                    .setMinSdkVersion(V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT)
                                    .setV1SigningEnabled(false)
                                    .setV2SigningEnabled(false)
                                    .setV3SigningEnabled(true)
                                    .setV4SigningEnabled(true)
                                    .setHybridSignerConfig(hybridSignerConfig));
            File idsigFile = new File(signedApk.getCanonicalPath() + ".idsig");
            assertTrue(idsigFile.exists());

            try (RandomAccessFile idsigRaf = new RandomAccessFile(idsigFile, "r")) {
                DataSource idsigDs = DataSources.asDataSource(idsigRaf);
                Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
                V4Signature v4Sig = headerPair.getFirst();
                long verityTreeEnd = headerPair.getSecond();
                assertTrue(verityTreeEnd > 0 && verityTreeEnd < idsigDs.size());

                V4Signature.HashingInfo hashingInfo =
                        V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
                V4Signature.SigningInfos signingInfos =
                        V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
                assertEquals(0, signingInfos.signingInfo.signatureAlgorithmId);
                assertEquals(0, signingInfos.signingInfo.apkDigest.length);
                assertEquals(0, signingInfos.signingInfo.certificate.length);
                assertEquals(0, signingInfos.signingInfo.publicKey.length);
                assertEquals(0, signingInfos.signingInfo.signature.length);
                assertEquals(0, signingInfos.signingInfoBlocks.length);

                V4ExtensionRegion.ParseResult extResult =
                        V4ExtensionRegion.parse(idsigDs, verityTreeEnd);
                assertTrue(
                        "Expected extension region present, got: " + extResult.absentReason,
                        extResult.isPresent());
                assertEquals(1, extResult.entries.size());

                assertTrue(extResult.entries.get(0) instanceof V4ExtensionRegion.EntryV1);
                V4ExtensionRegion.EntryV1 entry =
                        (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
                assertEquals(V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID, entry.blockId);
                assertEquals(2, entry.signingInfos.size());
                verifyV42RecordSignature(
                        signedApk.length(),
                        hashingInfo,
                        entry.signingInfos.get(0),
                        entry.encodePrefix());
                verifyV42RecordSignature(
                        signedApk.length(),
                        hashingInfo,
                        entry.signingInfos.get(1),
                        entry.encodePrefix());
            }

            // Also verify 2-arg produceV4Signature and produceV4SignatureArtifacts on a
            // hybrid-only config:
            // 1. 2-arg produceV4Signature throws SignatureException for hybrid-only configs
            //    (matching pre-V4.2 behavior) without touching engine warnings.
            // 2. produceV4SignatureArtifacts() returns the placeholder IncFS header, extension
            //    region, tree-elided device .idsig, and Merkle tree without touching warnings.
            DefaultApkSignerEngine hybridOnlyEngine =
                    new DefaultApkSignerEngine.Builder(
                                    Collections.emptyList(),
                                    V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT)
                            .setV1SigningEnabled(false)
                            .setV2SigningEnabled(false)
                            .setV3SigningEnabled(true)
                            .setHybridSignerConfig(hybridSignerConfig)
                            .build();
            try (RandomAccessFile apkRaf = new RandomAccessFile(signedApk, "r")) {
                DataSource apkDs = DataSources.asDataSource(apkRaf);
                SignatureException hybridOnlyEx =
                        assertThrows(
                                SignatureException.class,
                                () ->
                                        hybridOnlyEngine.produceV4Signature(
                                                apkDs, new java.io.ByteArrayOutputStream()));
                assertTrue(
                        hybridOnlyEx.getMessage(),
                        hybridOnlyEx.getMessage().contains("produceV4SignatureArtifacts"));
                assertTrue(hybridOnlyEx.getCause() instanceof InvalidKeyException);
                assertTrue(hybridOnlyEngine.getWarnings().isEmpty());

                V4SignatureArtifacts artifacts =
                        hybridOnlyEngine.produceV4SignatureArtifacts(apkDs);
                assertTrue(
                        "produceV4SignatureArtifacts should not mutate engine warnings: "
                                + hybridOnlyEngine.getWarnings(),
                        hybridOnlyEngine.getWarnings().isEmpty());
                assertEquals(1, artifacts.getWarnings().size());
                assertTrue(artifacts.getWarnings().get(0).contains("SDK 37"));
                assertThrows(
                        UnsupportedOperationException.class,
                        () -> artifacts.getWarnings().add("unexpected"));
                byte[] incFsSig = artifacts.getIncFsSignature();
                byte[] extBytes = artifacts.getExtensionRegion();
                byte[] deviceIdsig = artifacts.getDeviceIdsig();
                byte[] treeBytes = artifacts.getMerkleTree();
                assertEquals(81, incFsSig.length);
                assertTrue(extBytes.length > 0);
                assertTrue(treeBytes.length > 0);

                // Hybrid-only with V3 signing disabled fails with a clear InvalidKeyException
                // rather than an opaque V3.2 parse error.
                DefaultApkSignerEngine hybridOnlyNoV3Engine =
                        new DefaultApkSignerEngine.Builder(
                                        Collections.emptyList(),
                                        V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT)
                                .setV1SigningEnabled(false)
                                .setV2SigningEnabled(false)
                                .setV3SigningEnabled(false)
                                .setHybridSignerConfig(hybridSignerConfig)
                                .build();
                SignatureException noV3Ex =
                        assertThrows(
                                SignatureException.class,
                                () -> hybridOnlyNoV3Engine.produceV4SignatureArtifacts(apkDs));
                assertTrue(noV3Ex.getCause() instanceof InvalidKeyException);
                assertTrue(
                        noV3Ex.getCause().getMessage(),
                        noV3Ex.getCause()
                                .getMessage()
                                .contains("require APK Signature Scheme v3 signing"));

                // Verify signV4() records the SDK 37 warning and neither produceV4Signature() nor
                // produceV4SignatureArtifacts() clears or adds to mWarnings.
                File signV4Out = mTemporaryFolder.newFile();
                hybridOnlyEngine.signV4(apkDs, signV4Out, false);
                assertEquals(1, hybridOnlyEngine.getWarnings().size());
                assertTrue(hybridOnlyEngine.getWarnings().get(0).contains("SDK 37"));
                V4SignatureArtifacts artifactsAfterSignV4 =
                        hybridOnlyEngine.produceV4SignatureArtifacts(apkDs);
                assertEquals(1, artifactsAfterSignV4.getWarnings().size());
                assertEquals(1, hybridOnlyEngine.getWarnings().size());
                assertThrows(
                        SignatureException.class,
                        () ->
                                hybridOnlyEngine.produceV4Signature(
                                        apkDs, new java.io.ByteArrayOutputStream()));
                assertEquals(1, hybridOnlyEngine.getWarnings().size());

                // getDeviceIdsig() == getIncFsSignature() || uint32(0) || getExtensionRegion()
                java.io.ByteArrayOutputStream expectedDeviceIdsig =
                        new java.io.ByteArrayOutputStream();
                expectedDeviceIdsig.write(incFsSig);
                expectedDeviceIdsig.write(new byte[4]); // uint32(0) verity_tree length
                expectedDeviceIdsig.write(extBytes);
                assertArrayEquals(expectedDeviceIdsig.toByteArray(), deviceIdsig);
                DataSource deviceIdsigDs = DataSources.asDataSource(ByteBuffer.wrap(deviceIdsig));
                Pair<V4Signature, Long> deviceIdsigHeader = V4Signature.readFrom(deviceIdsigDs);
                assertEquals(81L + 4L, deviceIdsigHeader.getSecond().longValue());
                V4ExtensionRegion.ParseResult deviceIdsigExt =
                        V4ExtensionRegion.parse(deviceIdsigDs, deviceIdsigHeader.getSecond());
                assertTrue(deviceIdsigExt.isPresent());
                assertEquals(1, deviceIdsigExt.entries.size());
                assertTrue(deviceIdsigExt.entries.get(0) instanceof V4ExtensionRegion.EntryV1);

                // incFsSig || sized_bytes(treeBytes) || extBytes matches the .idsig layout from
                // signV4. Because ML-DSA hedged signing randomizes the PQC signature bytes in
                // extBytes across invocations, header + tree bytes are byte-identical while the
                // parsed extension entry matches structurally (entry header fields, digests, certs,
                // public keys, algorithm IDs) and both records' cryptographic signatures verify.
                java.io.ByteArrayOutputStream reconstructedFull =
                        new java.io.ByteArrayOutputStream();
                reconstructedFull.write(incFsSig);
                ByteBuffer treeLenBuf =
                        ByteBuffer.allocate(4 + treeBytes.length)
                                .order(java.nio.ByteOrder.LITTLE_ENDIAN);
                treeLenBuf.putInt(treeBytes.length);
                treeLenBuf.put(treeBytes);
                reconstructedFull.write(treeLenBuf.array());
                reconstructedFull.write(extBytes);
                byte[] fullFileBytes = Files.readAllBytes(idsigFile.toPath());
                byte[] reconstructedBytes = reconstructedFull.toByteArray();
                assertEquals(fullFileBytes.length, reconstructedBytes.length);
                int headerAndTreeLen = incFsSig.length + 4 + treeBytes.length;
                assertArrayEquals(
                        Arrays.copyOf(fullFileBytes, headerAndTreeLen),
                        Arrays.copyOf(reconstructedBytes, headerAndTreeLen));

                DataSource reconstructedDs =
                        DataSources.asDataSource(ByteBuffer.wrap(reconstructedBytes));
                Pair<V4Signature, Long> reconHeaderPair = V4Signature.readFrom(reconstructedDs);
                assertEquals((long) headerAndTreeLen, reconHeaderPair.getSecond().longValue());
                V4Signature.HashingInfo reconHashingInfo =
                        V4Signature.HashingInfo.fromByteArray(
                                reconHeaderPair.getFirst().hashingInfo);
                V4ExtensionRegion.ParseResult reconExtResult =
                        V4ExtensionRegion.parse(reconstructedDs, reconHeaderPair.getSecond());
                assertTrue(reconExtResult.isPresent());
                assertEquals(1, reconExtResult.entries.size());
                assertTrue(reconExtResult.entries.get(0) instanceof V4ExtensionRegion.EntryV1);
                V4ExtensionRegion.EntryV1 reconEntry =
                        (V4ExtensionRegion.EntryV1) reconExtResult.entries.get(0);
                assertEquals(V4ExtensionRegion.ENTRY_VERSION_1, reconEntry.entryVersion);
                assertEquals(
                        V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID, reconEntry.blockId);
                assertEquals(
                        V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT, reconEntry.minSdkVersion);
                assertEquals(Integer.MAX_VALUE, reconEntry.maxSdkVersion);
                assertEquals(2, reconEntry.signingInfos.size());
                DataSource fullFileDs = DataSources.asDataSource(ByteBuffer.wrap(fullFileBytes));
                V4ExtensionRegion.EntryV1 origEntry =
                        (V4ExtensionRegion.EntryV1)
                                V4ExtensionRegion.parse(fullFileDs, headerAndTreeLen)
                                        .entries
                                        .get(0);
                assertArrayEquals(origEntry.encodePrefix(), reconEntry.encodePrefix());
                for (int i = 0; i < 2; i++) {
                    V4Signature.SigningInfo origSi = origEntry.signingInfos.get(i);
                    V4Signature.SigningInfo reconSi = reconEntry.signingInfos.get(i);
                    assertArrayEquals(origSi.apkDigest, reconSi.apkDigest);
                    assertArrayEquals(origSi.certificate, reconSi.certificate);
                    assertArrayEquals(origSi.additionalData, reconSi.additionalData);
                    assertArrayEquals(origSi.publicKey, reconSi.publicKey);
                    assertEquals(origSi.signatureAlgorithmId, reconSi.signatureAlgorithmId);
                }
                verifyV42RecordSignature(
                        signedApk.length(),
                        reconHashingInfo,
                        reconEntry.signingInfos.get(0),
                        reconEntry.encodePrefix());
                verifyV42RecordSignature(
                        signedApk.length(),
                        reconHashingInfo,
                        reconEntry.signingInfos.get(1),
                        reconEntry.encodePrefix());

                File reconstructedIdsigFile = mTemporaryFolder.newFile();
                Files.write(reconstructedIdsigFile.toPath(), reconstructedBytes);
                ApkVerifier.Result reconstructedVerify =
                        new ApkVerifier.Builder(signedApk)
                                .setV4SignatureFile(reconstructedIdsigFile)
                                .setMinCheckedPlatformVersion(
                                        V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT)
                                .build()
                                .verify();
                assertVerified(reconstructedVerify);
                assertTrue(reconstructedVerify.isVerifiedUsingV42ExtensionRegion());
                assertTrue(reconstructedVerify.isV4DefaultSignerPlaceholder());
            }

            ApkVerifier.Result verifyResult =
                    verify(signedApk, V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT);
            assertVerified(verifyResult);
            assertTrue(verifyResult.isVerifiedUsingV4Scheme());
            assertTrue(verifyResult.isVerifiedUsingV42ExtensionRegion());
            assertTrue(verifyResult.isV4DefaultSignerPlaceholder());
            assertResultContainsV4Signers(
                    verifyResult,
                    SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);
        } finally {
            if (addedProvider != null) {
                Security.removeProvider(addedProvider.getName());
            }
        }
    }

    @Test
    public void testV42_hybridAndRotatedV31_emitsDefaultV41BlockAndV42ExtensionEntry()
            throws Exception {
        Provider addedProvider = ApkSigTestUtils.installMlDsaProviderIfNeeded();
        try {
            assumeTrue("ML-DSA not available", ApkSigTestUtils.isMlDsaSupported());
            ApkSigner.SignerConfig originalSigner =
                    getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
            SigningCertificateLineage hybridClassicalLineage =
                    Resources.toSigningCertificateLineage(
                            ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
            ApkSigner.SignerConfig hybridClassicalSigner =
                    getDefaultSignerConfigFromResources(
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            false,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT + 1,
                            hybridClassicalLineage);
            SigningCertificateLineage hybridPqcLineage =
                    Resources.toSigningCertificateLineage(
                            ApkSignerTest.class, LINEAGE_RSA_ML_DSA_2_SIGNERS_RESOURCE_NAME);
            ApkSigner.SignerConfig hybridPqcSigner =
                    getDefaultSignerConfigFromResources(
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                            false,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT + 1,
                            hybridPqcLineage);
            ApkSigner.HybridSignerConfig hybridSignerConfig =
                    new ApkSigner.HybridSignerConfig.Builder()
                            .setClassicalSignerConfig(hybridClassicalSigner)
                            .setPqcSignerConfig(hybridPqcSigner)
                            .setMinSdkVersion(V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT + 1)
                            .setMaxSdkVersion(38)
                            .build();
            SigningCertificateLineage rotatedClassicalLineage =
                    Resources.toSigningCertificateLineage(
                            ApkSignerTest.class,
                            LINEAGE_RSA_RSA_ML_DSA_RSA_3_SIGNERS_RESOURCE_NAME);
            ApkSigner.SignerConfig rotatedClassicalSigner =
                    getDefaultSignerConfigFromResources(
                            THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                            false,
                            39,
                            rotatedClassicalLineage);

            File signedApk = mTemporaryFolder.newFile();
            File idsigFile = new File(signedApk.getCanonicalPath() + ".idsig");
            DataSource in =
                    DataSources.asDataSource(
                            ByteBuffer.wrap(Resources.toByteArray(getClass(), "original.apk")));
            ApkSigner apkSigner =
                    new ApkSigner.Builder(List.of(originalSigner, rotatedClassicalSigner))
                            .setInputApk(in)
                            .setOutputApk(signedApk)
                            .setV4SignatureOutputFile(idsigFile)
                            .setV4ErrorReportingEnabled(true)
                            .setV1SigningEnabled(true)
                            .setV2SigningEnabled(true)
                            .setV3SigningEnabled(true)
                            .setV4SigningEnabled(true)
                            .setHybridSignerConfig(hybridSignerConfig)
                            .build();
            apkSigner.sign();

            assertTrue(
                    "Unexpected warnings when hybrid minSdkVersion > 37: "
                            + apkSigner.getWarnings(),
                    apkSigner.getWarnings().isEmpty());

            try (RandomAccessFile idsigRaf = new RandomAccessFile(idsigFile, "r")) {
                DataSource idsigDs = DataSources.asDataSource(idsigRaf);
                Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
                V4Signature v4Sig = headerPair.getFirst();
                long verityTreeEnd = headerPair.getSecond();
                assertTrue(verityTreeEnd > 0 && verityTreeEnd < idsigDs.size());

                V4Signature.HashingInfo hashingInfo =
                        V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
                V4Signature.SigningInfos signingInfos =
                        V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
                assertArrayEquals(
                        originalSigner.getCertificates().get(0).getEncoded(),
                        signingInfos.signingInfo.certificate);
                assertEquals(1, signingInfos.signingInfoBlocks.length);
                assertEquals(
                        V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        signingInfos.signingInfoBlocks[0].blockId);
                V4Signature.SigningInfo v41SigningInfo =
                        V4Signature.SigningInfo.fromByteArray(
                                signingInfos.signingInfoBlocks[0].signingInfo);
                assertArrayEquals(
                        rotatedClassicalSigner.getCertificates().get(0).getEncoded(),
                        v41SigningInfo.certificate);

                V4ExtensionRegion.ParseResult extResult =
                        V4ExtensionRegion.parse(idsigDs, verityTreeEnd);
                assertTrue(
                        "Expected extension region present, got: " + extResult.absentReason,
                        extResult.isPresent());
                assertEquals(1, extResult.entries.size());

                assertTrue(extResult.entries.get(0) instanceof V4ExtensionRegion.EntryV1);
                V4ExtensionRegion.EntryV1 entry =
                        (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
                assertEquals(V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID, entry.blockId);
                // The dev-release hybrid signer is encoded with minSdkVersion 37 plus the
                // targets-dev-release attribute, which matches SDK_INT 37 on pre-bump dev builds.
                assertEquals(37, entry.minSdkVersion);
                assertEquals(38, entry.maxSdkVersion);
                assertEquals(2, entry.signingInfos.size());
                verifyV42RecordSignature(
                        signedApk.length(),
                        hashingInfo,
                        entry.signingInfos.get(0),
                        entry.encodePrefix());
                verifyV42RecordSignature(
                        signedApk.length(),
                        hashingInfo,
                        entry.signingInfos.get(1),
                        entry.encodePrefix());
            }

            ApkVerifier.Result verifyResult = verify(signedApk, null);
            assertVerified(verifyResult);
            assertTrue(verifyResult.isVerifiedUsingV4Scheme());
            assertTrue(verifyResult.isVerifiedUsingV42ExtensionRegion());
            assertFalse(verifyResult.isV4DefaultSignerPlaceholder());
            assertResultContainsV4Signers(
                    verifyResult,
                    FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                    SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                    THIRD_RSA_2048_SIGNER_RESOURCE_NAME);

            // Also verify DefaultApkSignerEngine.produceV4SignatureArtifacts(DataSource) and
            // backward-compatible 2-arg produceV4Signature(DataSource, OutputStream) for a
            // hybrid + V3.0 classical config with minSdkVersion >= 39 (no SDK 37 warning).
            ApkSigner.SignerConfig hybridClassical39 =
                    getDefaultSignerConfigFromResources(
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            false,
                            39,
                            hybridClassicalLineage);
            ApkSigner.SignerConfig hybridPqc39 =
                    getDefaultSignerConfigFromResources(
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                            false,
                            39,
                            hybridPqcLineage);
            ApkSigner.HybridSignerConfig hybrid39 =
                    new ApkSigner.HybridSignerConfig.Builder()
                            .setClassicalSignerConfig(hybridClassical39)
                            .setPqcSignerConfig(hybridPqc39)
                            .setMinSdkVersion(39)
                            .build();
            File signedApk39 = mTemporaryFolder.newFile();
            File idsigFile39 = new File(signedApk39.getCanonicalPath() + ".idsig");
            ApkSigner apkSigner39 =
                    new ApkSigner.Builder(List.of(originalSigner))
                            .setInputApk(
                                    DataSources.asDataSource(
                                            ByteBuffer.wrap(
                                                    Resources.toByteArray(
                                                            getClass(), "original.apk"))))
                            .setOutputApk(signedApk39)
                            .setV4SignatureOutputFile(idsigFile39)
                            .setV4ErrorReportingEnabled(true)
                            .setV1SigningEnabled(false)
                            .setV2SigningEnabled(false)
                            .setV3SigningEnabled(true)
                            .setV4SigningEnabled(true)
                            .setHybridSignerConfig(hybrid39)
                            .build();
            apkSigner39.sign();
            assertTrue(apkSigner39.getWarnings().isEmpty());
            assertTrue(idsigFile39.exists());
            // Pass AndroidSdkVersion.P (28) because signedApk39 disables V1 and V2 signing.
            ApkVerifier.Result verifyResult39 = verify(signedApk39, AndroidSdkVersion.P);
            assertVerified(verifyResult39);
            assertTrue(verifyResult39.isVerifiedUsingV4Scheme());
            assertTrue(verifyResult39.isVerifiedUsingV42ExtensionRegion());

            DefaultApkSignerEngine engine39 =
                    new DefaultApkSignerEngine.Builder(
                                    List.of(
                                            new DefaultApkSignerEngine.SignerConfig.Builder(
                                                            originalSigner.getName(),
                                                            originalSigner.getKeyConfig(),
                                                            originalSigner.getCertificates(),
                                                            originalSigner
                                                                    .getDeterministicDsaSigning())
                                                    .build()),
                                    AndroidSdkVersion.P)
                            .setV1SigningEnabled(false)
                            .setV2SigningEnabled(false)
                            .setV3SigningEnabled(true)
                            .setHybridSignerConfig(hybrid39)
                            .build();
            java.io.ByteArrayOutputStream legacySigOut = new java.io.ByteArrayOutputStream();
            byte[] legacyTreeBytes;
            V4SignatureArtifacts artifacts;
            try (RandomAccessFile apk39Raf = new RandomAccessFile(signedApk39, "r")) {
                DataSource apk39Ds = DataSources.asDataSource(apk39Raf);
                legacyTreeBytes = engine39.produceV4Signature(apk39Ds, legacySigOut);
                assertNotNull(legacyTreeBytes);
                assertTrue(legacyTreeBytes.length > 0);
                assertTrue(engine39.getWarnings().isEmpty());

                artifacts = engine39.produceV4SignatureArtifacts(apk39Ds);
                assertTrue(engine39.getWarnings().isEmpty());
                assertTrue(artifacts.getWarnings().isEmpty());
            }

            // Hybrid + classical with V3 signing disabled emits no V3.2 block and therefore emits
            // only the legacy V4 header (no extension region and no V3.2 parse failure).
            File signedApkNoV3 = mTemporaryFolder.newFile();
            File idsigFileNoV3 = new File(signedApkNoV3.getCanonicalPath() + ".idsig");
            ApkSigner apkSignerNoV3 =
                    new ApkSigner.Builder(List.of(originalSigner))
                            .setInputApk(
                                    DataSources.asDataSource(
                                            ByteBuffer.wrap(
                                                    Resources.toByteArray(
                                                            getClass(), "original.apk"))))
                            .setOutputApk(signedApkNoV3)
                            .setV4SignatureOutputFile(idsigFileNoV3)
                            .setV4ErrorReportingEnabled(true)
                            .setV1SigningEnabled(false)
                            .setV2SigningEnabled(true)
                            .setV3SigningEnabled(false)
                            .setV4SigningEnabled(true)
                            .setHybridSignerConfig(hybrid39)
                            .build();
            apkSignerNoV3.sign();
            assertTrue(apkSignerNoV3.getWarnings().isEmpty());
            try (RandomAccessFile noV3IdsigRaf = new RandomAccessFile(idsigFileNoV3, "r")) {
                DataSource noV3IdsigDs = DataSources.asDataSource(noV3IdsigRaf);
                Pair<V4Signature, Long> noV3Header = V4Signature.readFrom(noV3IdsigDs);
                assertEquals(noV3IdsigDs.size(), noV3Header.getSecond().longValue());
                V4ExtensionRegion.ParseResult noV3Ext =
                        V4ExtensionRegion.parse(noV3IdsigDs, noV3Header.getSecond());
                assertTrue(noV3Ext.isAbsent());
                assertFalse(noV3Ext.isMalformed());
            }
            byte[] incFsSig = artifacts.getIncFsSignature();
            byte[] extBytes = artifacts.getExtensionRegion();
            byte[] deviceIdsig = artifacts.getDeviceIdsig();
            byte[] treeBytes = artifacts.getMerkleTree();
            assertArrayEquals(legacySigOut.toByteArray(), incFsSig);
            assertArrayEquals(legacyTreeBytes, treeBytes);
            assertTrue(extBytes.length > 0);

            // Verify legacySigOut / getIncFsSignature() has no trailing bytes when parsed as a
            // legacy V4Signature.
            java.io.ByteArrayInputStream legacyHeaderStream =
                    new java.io.ByteArrayInputStream(incFsSig);
            V4Signature.readFrom(legacyHeaderStream);
            assertEquals(0, legacyHeaderStream.available());

            // Verify getDeviceIdsig() equals getIncFsSignature() || uint32(0) ||
            // getExtensionRegion() and parses cleanly to the expected V4.2 entry.
            java.io.ByteArrayOutputStream expectedDeviceIdsig = new java.io.ByteArrayOutputStream();
            expectedDeviceIdsig.write(incFsSig);
            expectedDeviceIdsig.write(new byte[4]); // uint32(0) verity_tree length
            expectedDeviceIdsig.write(extBytes);
            assertArrayEquals(expectedDeviceIdsig.toByteArray(), deviceIdsig);

            DataSource producedDs = DataSources.asDataSource(ByteBuffer.wrap(deviceIdsig));
            Pair<V4Signature, Long> producedHeader = V4Signature.readFrom(producedDs);
            assertEquals(incFsSig.length + 4L, producedHeader.getSecond().longValue());
            V4ExtensionRegion.ParseResult producedExt =
                    V4ExtensionRegion.parse(producedDs, producedHeader.getSecond());
            assertTrue(producedExt.isPresent());
            assertEquals(1, producedExt.entries.size());
            assertTrue(producedExt.entries.get(0) instanceof V4ExtensionRegion.EntryV1);
            assertEquals(39, producedExt.entries.get(0).minSdkVersion);

            // Verify all getters return defensive copies.
            byte[] incFsCopy = artifacts.getIncFsSignature();
            byte[] extCopy = artifacts.getExtensionRegion();
            byte[] deviceIdsigCopy = artifacts.getDeviceIdsig();
            byte[] treeCopy = artifacts.getMerkleTree();
            incFsCopy[0] ^= (byte) 0xFF;
            extCopy[0] ^= (byte) 0xFF;
            deviceIdsigCopy[0] ^= (byte) 0xFF;
            treeCopy[0] ^= (byte) 0xFF;
            assertArrayEquals(incFsSig, artifacts.getIncFsSignature());
            assertArrayEquals(extBytes, artifacts.getExtensionRegion());
            assertArrayEquals(deviceIdsig, artifacts.getDeviceIdsig());
            assertArrayEquals(treeBytes, artifacts.getMerkleTree());
        } finally {
            if (addedProvider != null) {
                Security.removeProvider(addedProvider.getName());
            }
        }
    }

    @Test
    public void testV42_signerConfigValidationAndLegacyNoTrailingBytes() throws Exception {
        // 1. Legacy V4.0 output has no trailing extension bytes after verity_tree.
        ApkSigner.SignerConfig rsaSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        File legacyApk =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(List.of(rsaSigner))
                                .setV1SigningEnabled(false)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true)
                                .setV4SigningEnabled(true));
        File legacyIdsig = new File(legacyApk.getCanonicalPath() + ".idsig");
        try (RandomAccessFile raf = new RandomAccessFile(legacyIdsig, "r")) {
            DataSource ds = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(ds);
            assertEquals(ds.size(), headerPair.getSecond().longValue());
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(ds, headerPair.getSecond());
            assertTrue(extResult.isAbsent());
            assertFalse(extResult.isMalformed());
        }

        // 1a. Classical-only produceV4SignatureArtifacts() returns an empty extension region,
        // deviceIdsig == incFsSignature || uint32(0), defensive copies, and no warnings.
        DefaultApkSignerEngine classicalEngine =
                new DefaultApkSignerEngine.Builder(
                                List.of(
                                        new DefaultApkSignerEngine.SignerConfig.Builder(
                                                        rsaSigner.getName(),
                                                        rsaSigner.getKeyConfig(),
                                                        rsaSigner.getCertificates(),
                                                        rsaSigner.getDeterministicDsaSigning())
                                                .build()),
                                AndroidSdkVersion.P)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .build();
        try (RandomAccessFile apkRaf = new RandomAccessFile(legacyApk, "r")) {
            DataSource apkDs = DataSources.asDataSource(apkRaf);
            java.io.ByteArrayOutputStream legacySigOut = new java.io.ByteArrayOutputStream();
            byte[] legacyTree = classicalEngine.produceV4Signature(apkDs, legacySigOut);
            assertTrue(classicalEngine.getWarnings().isEmpty());

            V4SignatureArtifacts artifacts = classicalEngine.produceV4SignatureArtifacts(apkDs);
            assertTrue(classicalEngine.getWarnings().isEmpty());
            assertTrue(artifacts.getWarnings().isEmpty());
            byte[] incFsSig = artifacts.getIncFsSignature();
            byte[] extBytes = artifacts.getExtensionRegion();
            byte[] deviceIdsig = artifacts.getDeviceIdsig();
            byte[] treeBytes = artifacts.getMerkleTree();
            assertArrayEquals(legacySigOut.toByteArray(), incFsSig);
            assertEquals(0, extBytes.length);
            assertArrayEquals(legacyTree, treeBytes);

            java.io.ByteArrayOutputStream expectedDeviceIdsig =
                    new java.io.ByteArrayOutputStream();
            expectedDeviceIdsig.write(incFsSig);
            expectedDeviceIdsig.write(new byte[4]); // uint32(0) verity_tree length
            assertArrayEquals(expectedDeviceIdsig.toByteArray(), deviceIdsig);
            DataSource deviceIdsigDs = DataSources.asDataSource(ByteBuffer.wrap(deviceIdsig));
            Pair<V4Signature, Long> deviceIdsigHeader = V4Signature.readFrom(deviceIdsigDs);
            assertEquals(deviceIdsigDs.size(), deviceIdsigHeader.getSecond().longValue());
            V4ExtensionRegion.ParseResult deviceIdsigExt =
                    V4ExtensionRegion.parse(deviceIdsigDs, deviceIdsigHeader.getSecond());
            assertTrue(deviceIdsigExt.isAbsent());
            assertFalse(deviceIdsigExt.isMalformed());
            assertEquals(V4ExtensionRegion.AbsentReason.NO_TRAILER, deviceIdsigExt.absentReason);

            // Defensive copy checks (including distinct empty extensionRegion array).
            assertTrue(extBytes != artifacts.getExtensionRegion());
            byte[] incFsCopy = artifacts.getIncFsSignature();
            byte[] deviceIdsigCopy = artifacts.getDeviceIdsig();
            byte[] treeCopy = artifacts.getMerkleTree();
            incFsCopy[0] ^= (byte) 0xFF;
            deviceIdsigCopy[0] ^= (byte) 0xFF;
            treeCopy[0] ^= (byte) 0xFF;
            assertArrayEquals(incFsSig, artifacts.getIncFsSignature());
            assertArrayEquals(deviceIdsig, artifacts.getDeviceIdsig());
            assertArrayEquals(treeBytes, artifacts.getMerkleTree());
        }

        // 1b. Legacy V4.1 (V3.0 + rotated V3.1) output also has no trailing extension bytes.
        SigningCertificateLineage v41Lineage =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig rotatedSigner =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.T,
                        v41Lineage);
        File v41Apk =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(List.of(rsaSigner, rotatedSigner))
                                .setV1SigningEnabled(false)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true)
                                .setV4SigningEnabled(true));
        File v41Idsig = new File(v41Apk.getCanonicalPath() + ".idsig");
        try (RandomAccessFile raf = new RandomAccessFile(v41Idsig, "r")) {
            DataSource ds = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(ds);
            assertEquals(ds.size(), headerPair.getSecond().longValue());
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(ds, headerPair.getSecond());
            assertTrue(extResult.isAbsent());
            assertFalse(extResult.isMalformed());
        }

        // 2. V4SchemeSigner.SignerConfig validation checks.
        ApkSigningBlockUtils.SignerConfig sc = new ApkSigningBlockUtils.SignerConfig();
        sc.certificates = rsaSigner.getCertificates();
        assertThrows(
                InvalidKeyException.class,
                () ->
                        new V4SchemeSigner.SignerConfig(
                                Collections.emptyList(), null, Collections.emptyList()));
        assertThrows(
                InvalidKeyException.class,
                () ->
                        new V4SchemeSigner.SignerConfig(
                                List.of(sc), List.of(sc, sc), Collections.emptyList()));
        assertThrows(
                InvalidKeyException.class,
                () ->
                        new V4SchemeSigner.SignerConfig(
                                List.of(sc),
                                null,
                                List.of(
                                        new V4SchemeSigner.ExtensionEntryConfig(
                                                V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                                                39,
                                                38,
                                                List.of(sc)))));
        assertThrows(
                InvalidKeyException.class,
                () ->
                        new V4SchemeSigner.SignerConfig(
                                List.of(sc),
                                null,
                                List.of(
                                        new V4SchemeSigner.ExtensionEntryConfig(
                                                V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                                                37,
                                                38,
                                                Collections.emptyList()))));
        V4SchemeSigner.ExtensionEntryConfig e1 =
                new V4SchemeSigner.ExtensionEntryConfig(
                        V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, 38, List.of(sc));
        V4SchemeSigner.ExtensionEntryConfig e2 =
                new V4SchemeSigner.ExtensionEntryConfig(
                        V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 38, 40, List.of(sc));
        assertThrows(
                InvalidKeyException.class,
                () ->
                        new V4SchemeSigner.SignerConfig(
                                List.of(sc), null, List.of(e1, e2)));
        // Placeholder default V4 signer (empty v4Configs) cannot be combined with V4.1 blocks.
        assertThrows(
                InvalidKeyException.class,
                () ->
                        new V4SchemeSigner.SignerConfig(
                                Collections.emptyList(), List.of(sc), List.of(e1)));
    }

    @Test
    public void testV42_standalonePqcWithHybrid_rejectedForV4Signing() throws Exception {
        // Standalone PQC signer in mSignerConfigs/mTargetedSignerConfigs is still rejected for V4
        // signing even when a HybridSignerConfig is also present.
        Provider addedProvider = ApkSigTestUtils.installMlDsaProviderIfNeeded();
        try {
            assumeTrue("ML-DSA not available", ApkSigTestUtils.isMlDsaSupported());
            ApkSigner.SignerConfig rsaSigner =
                    getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
            SigningCertificateLineage v41Lineage =
                    Resources.toSigningCertificateLineage(
                            ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
            SigningCertificateLineage pqcLineage =
                    Resources.toSigningCertificateLineage(
                            ApkSignerTest.class, LINEAGE_RSA_ML_DSA_2_SIGNERS_RESOURCE_NAME);
            ApkSigner.SignerConfig standalonePqc =
                    getDefaultSignerConfigFromResources(
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME, false, 39, pqcLineage);
            ApkSigner.SignerConfig hybridClassical =
                    getDefaultSignerConfigFromResources(
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            false,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                            v41Lineage);
            ApkSigner.SignerConfig hybridPqc =
                    getDefaultSignerConfigFromResources(
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                            false,
                            V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT,
                            pqcLineage);
            ApkSigner.HybridSignerConfig hybridCfg =
                    new ApkSigner.HybridSignerConfig.Builder()
                            .setClassicalSignerConfig(hybridClassical)
                            .setPqcSignerConfig(hybridPqc)
                            .setMaxSdkVersion(38)
                            .build();
            DefaultApkSignerEngine standalonePqcEngine =
                    new DefaultApkSignerEngine.Builder(
                                    List.of(
                                            new DefaultApkSignerEngine.SignerConfig.Builder(
                                                            rsaSigner.getName(),
                                                            rsaSigner.getKeyConfig(),
                                                            rsaSigner.getCertificates(),
                                                            false)
                                                    .build(),
                                            new DefaultApkSignerEngine.SignerConfig.Builder(
                                                            standalonePqc.getName(),
                                                            standalonePqc.getKeyConfig(),
                                                            standalonePqc.getCertificates(),
                                                            false)
                                                    // Use Integer.MAX_VALUE to pass
                                                    // processV3Configs's
                                                    // MIN_SDK_WITH_SINGLE_PQC_SUPPORT gate;
                                                    // processV31SignerConfigs moves this signer
                                                    // to v41Configs, where createV4SignerConfig
                                                    // rejects standalone PQC signers.
                                                    .setLineageForMinSdkVersion(
                                                            pqcLineage, Integer.MAX_VALUE)
                                                    .build()),
                                    AndroidSdkVersion.P)
                            .setV1SigningEnabled(false)
                            .setV2SigningEnabled(false)
                            .setV3SigningEnabled(true)
                            .setHybridSignerConfig(hybridCfg)
                            .build();
            File dummyOut = mTemporaryFolder.newFile();
            DataSource realApkDs = Resources.toDataSource(getClass(), "original.apk");
            SignatureException ex =
                    assertThrows(
                            SignatureException.class,
                            () -> standalonePqcEngine.signV4(realApkDs, dummyOut, false));
            assertTrue(ex.getCause() instanceof InvalidKeyException);
            assertTrue(
                    ex.getCause().getMessage(),
                    ex.getCause()
                            .getMessage()
                            .contains("does not currently support PQC signers"));
        } finally {
            if (addedProvider != null) {
                Security.removeProvider(addedProvider.getName());
            }
        }
    }

    @Test
    public void testV32_mlDsaOidAlgorithmNamesAndParseSignersSkipsCrossBlockHybridMinSdkCheck()
            throws Exception {
        // 1. V3SchemeSigner.getSuggestedSignatureAlgorithms accepts NIST ML-DSA OID strings
        //    ("2.16.840.1.101.3.4.3.18" for ML-DSA-65, "2.16.840.1.101.3.4.3.19" for ML-DSA-87)
        //    and rejects unknown key algorithm names.
        PublicKey mlDsa65OidKey =
                new PublicKey() {
                    @Override
                    public String getAlgorithm() {
                        return "2.16.840.1.101.3.4.3.18";
                    }

                    @Override
                    public String getFormat() {
                        return "X.509";
                    }

                    @Override
                    public byte[] getEncoded() {
                        return new byte[0];
                    }
                };
        assertEquals(
                List.of(SignatureAlgorithm.ML_DSA),
                com.android.apksig.internal.apk.v3.V3SchemeSigner.getSuggestedSignatureAlgorithms(
                        mlDsa65OidKey, 37, false, false));

        PublicKey mlDsa87OidKey =
                new PublicKey() {
                    @Override
                    public String getAlgorithm() {
                        return "2.16.840.1.101.3.4.3.19";
                    }

                    @Override
                    public String getFormat() {
                        return "X.509";
                    }

                    @Override
                    public byte[] getEncoded() {
                        return new byte[0];
                    }
                };
        assertEquals(
                List.of(SignatureAlgorithm.ML_DSA),
                com.android.apksig.internal.apk.v3.V3SchemeSigner.getSuggestedSignatureAlgorithms(
                        mlDsa87OidKey, 37, false, false));

        PublicKey unknownKey =
                new PublicKey() {
                    @Override
                    public String getAlgorithm() {
                        return "2.16.840.1.101.3.4.3.99";
                    }

                    @Override
                    public String getFormat() {
                        return "X.509";
                    }

                    @Override
                    public byte[] getEncoded() {
                        return new byte[0];
                    }
                };
        assertThrows(
                InvalidKeyException.class,
                () ->
                        com.android.apksig.internal.apk.v3.V3SchemeSigner
                                .getSuggestedSignatureAlgorithms(unknownKey, 37, false, false));

        // 2. V3SchemeVerifier.parseSigners (mFullVerification == false) skips the cross-block
        //    HYBRID_MIN_SDK_VERSION_ATTR_ID check when parsing a V3.0 block that carries
        //    HYBRID_MIN_SDK_VERSION_ATTR_ID.
        DataSource hybridApk =
                Resources.toDataSource(
                        ApkVerifierTest.class, "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");
        ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(hybridApk);
        ApkSigningBlockUtils.Result v30Result =
                new ApkSigningBlockUtils.Result(
                        ApkSigningBlockUtils.VERSION_APK_SIGNATURE_SCHEME_V3);
        SignatureInfo v30SigInfo =
                ApkSigningBlockUtils.findSignature(
                        hybridApk,
                        zipSections,
                        V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID,
                        v30Result);
        com.android.apksig.internal.apk.v3.V3SchemeVerifier.parseSigners(
                v30SigInfo.signatureBlock, new java.util.HashSet<>(), v30Result);
        assertFalse(v30Result.containsErrors());
        assertEquals(1, v30Result.signers.size());
        assertFalse(v30Result.signers.get(0).containsErrors());
    }

    @Test
    public void testV42_twoRotatedV31Signers_emitsFirstInV41BlockAndSecondInExtensionEntry()
            throws Exception {
        SigningCertificateLineage.SignerConfig firstLineageConfig =
                Resources.toLineageSignerConfig(getClass(), FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig secondLineageConfig =
                Resources.toLineageSignerConfig(getClass(), SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig thirdLineageConfig =
                Resources.toLineageSignerConfig(getClass(), FIRST_RSA_4096_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage12 =
                new SigningCertificateLineage.Builder(firstLineageConfig, secondLineageConfig)
                        .build();
        SigningCertificateLineage lineage123 =
                lineage12.spawnDescendant(secondLineageConfig, thirdLineageConfig);

        ApkSigner.SignerConfig originalSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig firstRotatedSigner =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.V,
                        lineage12);
        ApkSigner.SignerConfig secondRotatedSigner =
                getDefaultSignerConfigFromResources(
                        FIRST_RSA_4096_SIGNER_RESOURCE_NAME,
                        false,
                        39,
                        lineage123);

        File signedApk =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(
                                        Arrays.asList(
                                                originalSigner,
                                                firstRotatedSigner,
                                                secondRotatedSigner))
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true)
                                .setV4SigningEnabled(true));
        File idsigFile = new File(signedApk.getCanonicalPath() + ".idsig");
        assertTrue(idsigFile.exists());

        ApkVerifier.Result verifyResult = verify(signedApk, null);
        assertVerified(verifyResult);
        assertVerificationWarning(verifyResult, null);
        assertTrue(verifyResult.isVerifiedUsingV4Scheme());
        assertTrue(verifyResult.isVerifiedUsingV42ExtensionRegion());
        assertResultContainsV4Signers(
                verifyResult,
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                FIRST_RSA_4096_SIGNER_RESOURCE_NAME);

        try (RandomAccessFile idsigRaf = new RandomAccessFile(idsigFile, "r")) {
            DataSource idsigDs = DataSources.asDataSource(idsigRaf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();
            long verityTreeEnd = headerPair.getSecond();
            assertTrue(verityTreeEnd > 0 && verityTreeEnd < idsigDs.size());

            V4Signature.HashingInfo hashingInfo =
                    V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
            V4Signature.SigningInfos signingInfos =
                    V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
            assertArrayEquals(
                    originalSigner.getCertificates().get(0).getEncoded(),
                    signingInfos.signingInfo.certificate);
            assertEquals(1, signingInfos.signingInfoBlocks.length);
            assertEquals(
                    V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                    signingInfos.signingInfoBlocks[0].blockId);
            V4Signature.SigningInfo v41SigningInfo =
                    V4Signature.SigningInfo.fromByteArray(
                            signingInfos.signingInfoBlocks[0].signingInfo);
            assertArrayEquals(
                    firstRotatedSigner.getCertificates().get(0).getEncoded(),
                    v41SigningInfo.certificate);
            // RSA-2048 uses CHUNKED_SHA256 (32 bytes); verify exact digest bytes match V3.1 signer.
            assertEquals(32, v41SigningInfo.apkDigest.length);
            List<ApkVerifier.Result.V3SchemeSignerInfo> v31Signers =
                    verifyResult.getV31SchemeSigners();
            assertEquals(2, v31Signers.size());
            ApkVerifier.Result.V3SchemeSignerInfo v31First =
                    v31Signers.get(0).getMinSdkVersion() == AndroidSdkVersion.V
                            ? v31Signers.get(0)
                            : v31Signers.get(1);
            ApkVerifier.Result.V3SchemeSignerInfo v31Second =
                    v31Signers.get(0).getMinSdkVersion() == 39
                            ? v31Signers.get(0)
                            : v31Signers.get(1);
            assertArrayEquals(
                    v31First.getContentDigests().get(0).getValue(), v41SigningInfo.apkDigest);

            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, verityTreeEnd);
            assertTrue(
                    "Expected extension region present, got: " + extResult.absentReason,
                    extResult.isPresent());
            assertEquals(1, extResult.entries.size());

            V4ExtensionRegion.EntryV1 entry = (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
            assertEquals(V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID, entry.blockId);
            assertEquals(V4ExtensionRegion.ENTRY_VERSION_1, entry.entryVersion);
            assertEquals(39, entry.minSdkVersion);
            assertEquals(Integer.MAX_VALUE, entry.maxSdkVersion);
            assertEquals(1, entry.signingInfos.size());

            V4Signature.SigningInfo extSigningInfo = entry.signingInfos.get(0);
            assertArrayEquals(
                    secondRotatedSigner.getCertificates().get(0).getEncoded(),
                    extSigningInfo.certificate);
            // RSA-4096 uses CHUNKED_SHA512 (64 bytes), proving per-signer V3.1 digest selection.
            assertEquals(64, extSigningInfo.apkDigest.length);
            assertArrayEquals(
                    v31Second.getContentDigests().get(0).getValue(), extSigningInfo.apkDigest);
            verifyV42RecordSignature(
                    signedApk.length(), hashingInfo, extSigningInfo, entry.encodePrefix());
        }
    }

    @Test
    public void testV42_twoV31SignersTargetingSdk37OrBelow_refusesV4Signing() throws Exception {
        SigningCertificateLineage.SignerConfig firstLineageConfig =
                Resources.toLineageSignerConfig(getClass(), FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig secondLineageConfig =
                Resources.toLineageSignerConfig(getClass(), SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig thirdLineageConfig =
                Resources.toLineageSignerConfig(getClass(), THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig fourthLineageConfig =
                Resources.toLineageSignerConfig(getClass(), FIRST_RSA_4096_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage12 =
                new SigningCertificateLineage.Builder(firstLineageConfig, secondLineageConfig)
                        .build();
        SigningCertificateLineage lineage123 =
                lineage12.spawnDescendant(secondLineageConfig, thirdLineageConfig);
        SigningCertificateLineage lineage1234 =
                lineage123.spawnDescendant(thirdLineageConfig, fourthLineageConfig);

        ApkSigner.SignerConfig originalSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig r1At33 =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.T,
                        lineage12);
        ApkSigner.SignerConfig r2At35 =
                getDefaultSignerConfigFromResources(
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.V,
                        lineage123);
        ApkSigner.SignerConfig r3At39 =
                getDefaultSignerConfigFromResources(
                        FIRST_RSA_4096_SIGNER_RESOURCE_NAME,
                        false,
                        39,
                        lineage1234);

        SignatureException ex =
                assertThrows(
                        SignatureException.class,
                        () ->
                                sign(
                                        "original.apk",
                                        new ApkSigner.Builder(
                                                        Arrays.asList(
                                                                originalSigner,
                                                                r1At33,
                                                                r2At35,
                                                                r3At39))
                                                .setV1SigningEnabled(false)
                                                .setV2SigningEnabled(false)
                                                .setV3SigningEnabled(true)
                                                .setV4SigningEnabled(true)));
        assertTrue(ex.getCause() instanceof InvalidKeyException);
    }

    @Test
    public void testV42_allV31SignersAboveSdk37_placesLowestInV41BlockAndRestInExtensionEntries()
            throws Exception {
        SigningCertificateLineage.SignerConfig firstLineageConfig =
                Resources.toLineageSignerConfig(getClass(), FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig secondLineageConfig =
                Resources.toLineageSignerConfig(getClass(), SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig thirdLineageConfig =
                Resources.toLineageSignerConfig(getClass(), FIRST_RSA_4096_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage12 =
                new SigningCertificateLineage.Builder(firstLineageConfig, secondLineageConfig)
                        .build();
        SigningCertificateLineage lineage123 =
                lineage12.spawnDescendant(secondLineageConfig, thirdLineageConfig);

        ApkSigner.SignerConfig originalSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig r1At39 =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, 39, lineage12);
        ApkSigner.SignerConfig r2At41 =
                getDefaultSignerConfigFromResources(
                        FIRST_RSA_4096_SIGNER_RESOURCE_NAME, false, 41, lineage123);

        // 1. DefaultApkSignerEngine always places the first V3.1 signer (r1At39) in the legacy
        //    V4.1 SigningInfoBlock (so SDK 38+ devices with apk_v42_hybrid_signing OFF still
        //    verify the first rotation) and places 2nd+ V3.1 signers (r2At41) in 0x1b93ad61
        //    extension entries, emitting a sign-time warning.
        File signedApk = mTemporaryFolder.newFile();
        File idsigFile = new File(signedApk.getCanonicalPath() + ".idsig");
        ApkSigner apkSigner =
                new ApkSigner.Builder(Arrays.asList(originalSigner, r1At39, r2At41))
                        .setInputApk(
                                DataSources.asDataSource(
                                        ByteBuffer.wrap(
                                                Resources.toByteArray(getClass(), "original.apk"))))
                        .setOutputApk(signedApk)
                        .setV4SignatureOutputFile(idsigFile)
                        .setV4ErrorReportingEnabled(true)
                        .setV1SigningEnabled(true)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .setV4SigningEnabled(true)
                        .build();
        apkSigner.sign();
        assertFalse(
                "Expected sign-time warning when 0x1b93ad61 extension entry is emitted",
                apkSigner.getWarnings().isEmpty());
        assertTrue(
                apkSigner.getWarnings().stream()
                        .anyMatch(w -> w.contains("0x1b93ad61")));

        try (RandomAccessFile idsigRaf = new RandomAccessFile(idsigFile, "r")) {
            DataSource idsigDs = DataSources.asDataSource(idsigRaf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature.SigningInfos signingInfos =
                    V4Signature.SigningInfos.fromByteArray(headerPair.getFirst().signingInfos);
            assertEquals(1, signingInfos.signingInfoBlocks.length);
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            assertTrue(extResult.isPresent());
            assertEquals(1, extResult.entries.size());
            assertEquals(41, extResult.entries.get(0).minSdkVersion);
            assertEquals(Integer.MAX_VALUE, extResult.entries.get(0).maxSdkVersion);
        }

        ApkVerifier.Result verifyResult = verify(signedApk, null);
        assertVerified(verifyResult);
        assertTrue(verifyResult.isVerifiedUsingV4Scheme());
        assertTrue(verifyResult.isVerifiedUsingV42ExtensionRegion());

        // 2. Also verify V4SchemeSigner directly when v41Configs == null and both V3.1 signers
        //    ([39, 40] and [41, MAX_VALUE]) are placed in 0x1b93ad61 extension entries.
        ApkSigningBlockUtils.SignerConfig v40Sc = buildV4SignerConfig(originalSigner, 28, 38);
        ApkSigningBlockUtils.SignerConfig r1Sc = buildV4SignerConfig(r1At39, 39, 40);
        ApkSigningBlockUtils.SignerConfig r2Sc =
                buildV4SignerConfig(r2At41, 41, Integer.MAX_VALUE);
        V4SchemeSigner.SignerConfig extOnlyV31Config =
                new V4SchemeSigner.SignerConfig(
                        Collections.singletonList(v40Sc),
                        null,
                        Arrays.asList(
                                new V4SchemeSigner.ExtensionEntryConfig(
                                        V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                                        39,
                                        40,
                                        Collections.singletonList(r1Sc)),
                                new V4SchemeSigner.ExtensionEntryConfig(
                                        V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                                        41,
                                        Integer.MAX_VALUE,
                                        Collections.singletonList(r2Sc))));
        try (RandomAccessFile apkRaf = new RandomAccessFile(signedApk, "r")) {
            V4SchemeSigner.generateV4Signature(
                    RunnablesExecutor.SINGLE_THREADED,
                    DataSources.asDataSource(apkRaf),
                    extOnlyV31Config,
                    idsigFile,
                    null);
        }
        try (RandomAccessFile idsigRaf = new RandomAccessFile(idsigFile, "r")) {
            DataSource idsigDs = DataSources.asDataSource(idsigRaf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature.SigningInfos signingInfos =
                    V4Signature.SigningInfos.fromByteArray(headerPair.getFirst().signingInfos);
            assertEquals(0, signingInfos.signingInfoBlocks.length);
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            assertTrue(extResult.isPresent());
            assertEquals(2, extResult.entries.size());
            assertEquals(39, extResult.entries.get(0).minSdkVersion);
            assertEquals(40, extResult.entries.get(0).maxSdkVersion);
            assertEquals(41, extResult.entries.get(1).minSdkVersion);
            assertEquals(Integer.MAX_VALUE, extResult.entries.get(1).maxSdkVersion);
        }
        ApkVerifier.Result extOnlyVerifyResult = verify(signedApk, null);
        assertVerified(extOnlyVerifyResult);
        assertTrue(extOnlyVerifyResult.isVerifiedUsingV4Scheme());
        assertTrue(extOnlyVerifyResult.isVerifiedUsingV42ExtensionRegion());
    }

    @Test
    public void testV42_twoRotatedV31SignersPlusHybridV32_signsAndVerifies() throws Exception {
        Provider addedProvider = ApkSigTestUtils.installMlDsaProviderIfNeeded();
        try {
            assumeTrue("ML-DSA not available", ApkSigTestUtils.isMlDsaSupported());
            SigningCertificateLineage.SignerConfig firstLineageConfig =
                    Resources.toLineageSignerConfig(
                            getClass(), FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
            SigningCertificateLineage.SignerConfig secondLineageConfig =
                    Resources.toLineageSignerConfig(
                            getClass(), SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
            SigningCertificateLineage.SignerConfig thirdLineageConfig =
                    Resources.toLineageSignerConfig(
                            getClass(), THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
            SigningCertificateLineage.SignerConfig fourthLineageConfig =
                    Resources.toLineageSignerConfig(
                            getClass(), FIRST_RSA_4096_SIGNER_RESOURCE_NAME);
            ApkSigner.SignerConfig mldsaTemp =
                    getDefaultSignerConfigFromResources(
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME, false, 40, null);
            SigningCertificateLineage.SignerConfig mldsaLineageConfig =
                    new SigningCertificateLineage.SignerConfig.Builder(
                                    mldsaTemp.getKeyConfig(), mldsaTemp.getCertificates().get(0))
                            .build();

            SigningCertificateLineage lineage12 =
                    new SigningCertificateLineage.Builder(firstLineageConfig, secondLineageConfig)
                            .build();
            SigningCertificateLineage lineage123 =
                    lineage12.spawnDescendant(secondLineageConfig, thirdLineageConfig);
            SigningCertificateLineage hybridClassicalLineage =
                    lineage123.spawnDescendant(thirdLineageConfig, fourthLineageConfig);
            SigningCertificateLineage hybridPqcLineage =
                    lineage123.spawnDescendant(thirdLineageConfig, mldsaLineageConfig);

            ApkSigner.SignerConfig originalSigner =
                    getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
            ApkSigner.SignerConfig r1At35 =
                    getDefaultSignerConfigFromResources(
                            SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                            false,
                            AndroidSdkVersion.V,
                            lineage12);
            ApkSigner.SignerConfig r2At39 =
                    getDefaultSignerConfigFromResources(
                            THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, 39, lineage123);
            ApkSigner.SignerConfig hybridClassical =
                    getDefaultSignerConfigFromResources(
                            FIRST_RSA_4096_SIGNER_RESOURCE_NAME,
                            false,
                            40,
                            hybridClassicalLineage);
            ApkSigner.SignerConfig hybridPqc =
                    getDefaultSignerConfigFromResources(
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                            false,
                            40,
                            hybridPqcLineage);
            ApkSigner.HybridSignerConfig hybridConfig =
                    new ApkSigner.HybridSignerConfig.Builder()
                            .setClassicalSignerConfig(hybridClassical)
                            .setPqcSignerConfig(hybridPqc)
                            .setMinSdkVersion(40)
                            .build();

            File signedApk =
                    sign(
                            "original.apk",
                            new ApkSigner.Builder(Arrays.asList(originalSigner, r1At35, r2At39))
                                    .setV1SigningEnabled(true)
                                    .setV2SigningEnabled(true)
                                    .setV3SigningEnabled(true)
                                    .setV4SigningEnabled(true)
                                    .setHybridSignerConfig(hybridConfig));

            ApkVerifier.Result verifyResult = verify(signedApk, null);
            assertVerified(verifyResult);
            assertTrue(verifyResult.isVerifiedUsingV4Scheme());
            assertTrue(verifyResult.isVerifiedUsingV42ExtensionRegion());
            assertFalse(verifyResult.isV4DefaultSignerPlaceholder());
            assertEquals(2, verifyResult.getV42Entries().size());
            assertResultContainsV4Signers(
                    verifyResult,
                    FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                    SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                    THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                    FIRST_RSA_4096_SIGNER_RESOURCE_NAME,
                    ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME);

            File idsigFile = new File(signedApk.getCanonicalPath() + ".idsig");
            try (RandomAccessFile idsigRaf = new RandomAccessFile(idsigFile, "r")) {
                DataSource idsigDs = DataSources.asDataSource(idsigRaf);
                Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
                V4Signature v4Sig = headerPair.getFirst();
                V4Signature.HashingInfo hashingInfo =
                        V4Signature.HashingInfo.fromByteArray(v4Sig.hashingInfo);
                V4Signature.SigningInfos signingInfos =
                        V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
                assertArrayEquals(
                        originalSigner.getCertificates().get(0).getEncoded(),
                        signingInfos.signingInfo.certificate);
                assertEquals(1, signingInfos.signingInfoBlocks.length);
                V4Signature.SigningInfo v41Info =
                        V4Signature.SigningInfo.fromByteArray(
                                signingInfos.signingInfoBlocks[0].signingInfo);
                assertArrayEquals(
                        r1At35.getCertificates().get(0).getEncoded(), v41Info.certificate);

                V4ExtensionRegion.ParseResult extResult =
                        V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
                assertTrue(extResult.isPresent());
                assertEquals(2, extResult.entries.size());
                for (V4ExtensionRegion.Entry rawEntry : extResult.entries) {
                    assertTrue(rawEntry instanceof V4ExtensionRegion.EntryV1);
                    V4ExtensionRegion.EntryV1 entry = (V4ExtensionRegion.EntryV1) rawEntry;
                    if (entry.blockId == V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID) {
                        assertEquals(40, entry.minSdkVersion);
                        assertEquals(Integer.MAX_VALUE, entry.maxSdkVersion);
                        assertEquals(2, entry.signingInfos.size());
                    } else if (entry.blockId
                            == V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID) {
                        assertEquals(39, entry.minSdkVersion);
                        assertEquals(Integer.MAX_VALUE, entry.maxSdkVersion);
                        assertEquals(1, entry.signingInfos.size());
                        assertArrayEquals(
                                r2At39.getCertificates().get(0).getEncoded(),
                                entry.signingInfos.get(0).certificate);
                    } else {
                        fail("Unexpected extension entry blockId: " + entry.blockId);
                    }
                    for (V4Signature.SigningInfo si : entry.signingInfos) {
                        verifyV42RecordSignature(
                                signedApk.length(), hashingInfo, si, entry.encodePrefix());
                    }
                }
            }
        } finally {
            if (addedProvider != null) {
                Security.removeProvider(addedProvider.getName());
            }
        }
    }

    @Test
    public void testV42_threeRotatedV31SignersAndCujBoundary35To37And38Plus_signsAndVerifies()
            throws Exception {
        // 1. 3 rotated V3.1 signers: original (<=34), R1 (35..38), R2 (39..40), R3 (41..MAX_VALUE).
        //    R1 goes in V4.1 SigningInfoBlock; R2 and R3 go in 0x1b93ad61 extension entries.
        SigningCertificateLineage.SignerConfig firstLineageConfig =
                Resources.toLineageSignerConfig(getClass(), FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig secondLineageConfig =
                Resources.toLineageSignerConfig(getClass(), SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig thirdLineageConfig =
                Resources.toLineageSignerConfig(getClass(), THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig fourthLineageConfig =
                Resources.toLineageSignerConfig(getClass(), FIRST_RSA_4096_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage12 =
                new SigningCertificateLineage.Builder(firstLineageConfig, secondLineageConfig)
                        .build();
        SigningCertificateLineage lineage123 =
                lineage12.spawnDescendant(secondLineageConfig, thirdLineageConfig);
        SigningCertificateLineage lineage1234 =
                lineage123.spawnDescendant(thirdLineageConfig, fourthLineageConfig);

        ApkSigner.SignerConfig originalSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig r1At35 =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.V,
                        lineage12);
        ApkSigner.SignerConfig r2At39 =
                getDefaultSignerConfigFromResources(
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, 39, lineage123);
        ApkSigner.SignerConfig r3At41 =
                getDefaultSignerConfigFromResources(
                        FIRST_RSA_4096_SIGNER_RESOURCE_NAME, false, 41, lineage1234);

        File threeRotatedApk =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(
                                        Arrays.asList(originalSigner, r1At35, r2At39, r3At41))
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true)
                                .setV4SigningEnabled(true));
        ApkVerifier.Result threeRotatedResult = verify(threeRotatedApk, null);
        assertVerified(threeRotatedResult);
        assertTrue(threeRotatedResult.isVerifiedUsingV4Scheme());
        assertTrue(threeRotatedResult.isVerifiedUsingV42ExtensionRegion());
        assertEquals(2, threeRotatedResult.getV42Entries().size());
        assertResultContainsV4Signers(
                threeRotatedResult,
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                FIRST_RSA_4096_SIGNER_RESOURCE_NAME);

        // 2. Design CUJ 4 exact boundary [35, 37] in V4.1 SigningInfoBlock and [38, MAX_VALUE]
        //    in a 0x1b93ad61 V4.2 extension entry.
        File cuj4Apk =
                buildApkWithCustomTwoV31Signers(
                        originalSigner, lineage12, r1At35, 35, 37, lineage123, r2At39, 38);
        File cuj4Idsig = new File(cuj4Apk.getCanonicalPath() + ".idsig");
        ApkSigningBlockUtils.SignerConfig cuj4V40 = buildV4SignerConfig(originalSigner, 28, 34);
        ApkSigningBlockUtils.SignerConfig cuj4R1 = buildV4SignerConfig(r1At35, 35, 37);
        ApkSigningBlockUtils.SignerConfig cuj4R2 =
                buildV4SignerConfig(r2At39, 38, Integer.MAX_VALUE);
        V4SchemeSigner.SignerConfig cuj4V4Config =
                new V4SchemeSigner.SignerConfig(
                        Collections.singletonList(cuj4V40),
                        Collections.singletonList(cuj4R1),
                        Collections.singletonList(
                                new V4SchemeSigner.ExtensionEntryConfig(
                                        V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                                        38,
                                        Integer.MAX_VALUE,
                                        Collections.singletonList(cuj4R2))));
        try (RandomAccessFile apkRaf = new RandomAccessFile(cuj4Apk, "r")) {
            V4SchemeSigner.generateV4Signature(
                    RunnablesExecutor.SINGLE_THREADED,
                    DataSources.asDataSource(apkRaf),
                    cuj4V4Config,
                    cuj4Idsig,
                    null);
        }
        ApkVerifier.Result cuj4Result = verify(cuj4Apk, AndroidSdkVersion.P);
        assertVerified(cuj4Result);
        assertTrue(cuj4Result.isVerifiedUsingV4Scheme());
        assertTrue(cuj4Result.isVerifiedUsingV42ExtensionRegion());
        assertEquals(1, cuj4Result.getV42Entries().size());
        assertEquals(38, cuj4Result.getV42Entries().get(0).getMinSdkVersion());
        assertResultContainsV4Signers(
                cuj4Result,
                FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
    }

    private static ApkSigningBlockUtils.SignerConfig buildV4SignerConfig(
            ApkSigner.SignerConfig signerConfig, int minSdkVersion, int maxSdkVersion)
            throws Exception {
        ApkSigningBlockUtils.SignerConfig sc = new ApkSigningBlockUtils.SignerConfig();
        sc.keyConfig = signerConfig.getKeyConfig();
        sc.certificates = signerConfig.getCertificates();
        sc.minSdkVersion = minSdkVersion;
        sc.maxSdkVersion = maxSdkVersion;
        sc.signatureAlgorithms =
                V4SchemeSigner.getSuggestedSignatureAlgorithms(
                        signerConfig.getCertificates().get(0).getPublicKey(),
                        minSdkVersion,
                        true,
                        false);
        return sc;
    }

    private File buildApkWithCustomTwoV31Signers(
            ApkSigner.SignerConfig originalSigner,
            SigningCertificateLineage lineage12,
            ApkSigner.SignerConfig r1Signer,
            int r1MinSdk,
            int r1MaxSdk,
            SigningCertificateLineage lineage123,
            ApkSigner.SignerConfig r2Signer,
            int r2MinSdk)
            throws Exception {
        byte[] rawApkBytes = Resources.toByteArray(getClass(), "original.apk");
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
                buildV4SignerConfig(originalSigner, 28, r1MinSdk - 1);
        ApkSigningBlockUtils.SignerConfig v31R1Sc =
                buildV4SignerConfig(r1Signer, r1MinSdk, r1MaxSdk);
        v31R1Sc.signingCertificateLineage = lineage12;
        ApkSigningBlockUtils.SignerConfig v31R2Sc =
                buildV4SignerConfig(r2Signer, r2MinSdk, Integer.MAX_VALUE);
        v31R2Sc.signingCertificateLineage = lineage123;

        ApkSigningBlockUtils.SigningSchemeBlockAndDigests v31Block =
                new com.android.apksig.internal.apk.v3.V3SchemeSigner.Builder(
                                beforeCentralDir,
                                centralDir,
                                DataSources.asDataSource(eocdBuf.slice()),
                                Arrays.asList(v31R1Sc, v31R2Sc))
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
                        .setMinSdkVersionForV31(r1MinSdk)
                        .build()
                        .generateApkSignatureSchemeV3BlockAndDigests();

        byte[] apkSigningBlock =
                ApkSigningBlockUtils.generateApkSigningBlock(
                        Arrays.asList(v30Block.signingSchemeBlock, v31Block.signingSchemeBlock));
        ByteBuffer updatedEocd = eocdBuf.duplicate();
        updatedEocd.order(java.nio.ByteOrder.LITTLE_ENDIAN);
        com.android.apksig.internal.zip.ZipUtils.setZipEocdCentralDirectoryOffset(
                updatedEocd,
                zipSections.getZipCentralDirectoryOffset() + apkSigningBlock.length);

        File outApk = mTemporaryFolder.newFile();
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(outApk)) {
            beforeCentralDir.feed(
                    0, beforeCentralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            out.write(apkSigningBlock);
            centralDir.feed(
                    0, centralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            byte[] eocdBytes = new byte[updatedEocd.remaining()];
            updatedEocd.get(eocdBytes);
            out.write(eocdBytes);
        }
        return outApk;
    }

    @Test
    public void testV42_legacyV41ReleaseAndDevReleaseV31Extension_signsAndVerifies()
            throws Exception {
        // V3.0 (FIRST) + V3.1 R1 (SECOND, [35, 37], legacy V4.1 slot) + V3.1 R2 (THIRD,
        // DEV_RELEASE -> encoded [37, MAX_VALUE] with TARGETS_DEV_RELEASE) must sign cleanly,
        // emit R2 in a dev-flagged 0x1b93ad61 extension entry, and verify via ApkVerifier.
        SigningCertificateLineage lineage12 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineage123 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig releaseSigner =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.V,
                        lineage12);
        ApkSigner.SignerConfig devReleaseSigner =
                getDefaultSignerConfigFromResources(
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        V3SchemeConstants.DEV_RELEASE,
                        lineage123);
        List<ApkSigner.SignerConfig> signerConfigs =
                Arrays.asList(originalSigner, releaseSigner, devReleaseSigner);

        File outApk = mTemporaryFolder.newFile("v42-v31-dev.apk");
        File outIdsig = new File(outApk.getCanonicalPath() + ".idsig");
        new ApkSigner.Builder(signerConfigs)
                .setInputApk(
                        DataSources.asDataSource(
                                ByteBuffer.wrap(Resources.toByteArray(getClass(), "original.apk"))))
                .setOutputApk(outApk)
                .setV4SignatureOutputFile(outIdsig)
                .setV4ErrorReportingEnabled(true)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(true)
                .build()
                .sign();

        try (RandomAccessFile raf = new RandomAccessFile(outIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4ExtensionRegion.ParseResult extResult =
                    V4ExtensionRegion.parse(idsigDs, headerPair.getSecond());
            assertTrue(extResult.isPresent());
            assertEquals(1, extResult.entries.size());
            assertTrue(extResult.entries.get(0) instanceof V4ExtensionRegion.EntryV1);
            V4ExtensionRegion.EntryV1 entry = (V4ExtensionRegion.EntryV1) extResult.entries.get(0);
            assertEquals(V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID, entry.blockId);
            assertEquals(V3SchemeConstants.PROD_RELEASE, entry.minSdkVersion);
            assertEquals(Integer.MAX_VALUE, entry.maxSdkVersion);
            assertEquals(V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE, entry.flags);
            assertTrue(entry.targetsDevRelease());
        }

        ApkVerifier.Result verifyResult =
                new ApkVerifier.Builder(outApk).setV4SignatureFile(outIdsig).build().verify();
        assertTrue(
                "Expected APK to verify, errors=" + verifyResult.getErrors(),
                verifyResult.isVerified());
        assertTrue(verifyResult.isVerifiedUsingV4Scheme());
        assertTrue(verifyResult.isVerifiedUsingV42ExtensionRegion());
        assertEquals(1, verifyResult.getV42Entries().size());
        assertEquals(
                V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE,
                verifyResult.getV42Entries().get(0).getFlags());
        assertTrue(verifyResult.getV42Entries().get(0).targetsDevRelease());
    }

    @Test
    public void testV42_overlappingV31ExtensionEntries_devReleaseAndReleasePair_refusesV4Signing()
            throws Exception {
        // Two V3.1 extension entries (2nd and 3rd V3.1 signers) with overlapping SDK ranges must
        // still be refused even when the later signer targets DEV_RELEASE, because platform entry
        // selection stops at the first match regardless of order.
        SigningCertificateLineage.SignerConfig firstLineageConfig =
                Resources.toLineageSignerConfig(getClass(), FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig secondLineageConfig =
                Resources.toLineageSignerConfig(getClass(), SECOND_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig thirdLineageConfig =
                Resources.toLineageSignerConfig(getClass(), THIRD_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage.SignerConfig fourthLineageConfig =
                Resources.toLineageSignerConfig(getClass(), FIRST_RSA_4096_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage12 =
                new SigningCertificateLineage.Builder(firstLineageConfig, secondLineageConfig)
                        .build();
        SigningCertificateLineage lineage123 =
                lineage12.spawnDescendant(secondLineageConfig, thirdLineageConfig);
        SigningCertificateLineage lineage1234 =
                lineage123.spawnDescendant(thirdLineageConfig, fourthLineageConfig);

        ApkSigner.SignerConfig originalSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig r1Legacy =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.V,
                        lineage12);
        ApkSigner.SignerConfig r2ExtRelease =
                getDefaultSignerConfigFromResources(
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, 36, lineage123);
        ApkSigner.SignerConfig r3ExtDev =
                getDefaultSignerConfigFromResources(
                        FIRST_RSA_4096_SIGNER_RESOURCE_NAME,
                        false,
                        V3SchemeConstants.DEV_RELEASE,
                        lineage1234);
        List<ApkSigner.SignerConfig> signerConfigs =
                Arrays.asList(originalSigner, r1Legacy, r2ExtRelease, r3ExtDev);

        SignatureException signEx =
                assertThrows(
                        SignatureException.class,
                        () ->
                                sign(
                                        "original.apk",
                                        new ApkSigner.Builder(signerConfigs)
                                                .setV1SigningEnabled(true)
                                                .setV2SigningEnabled(true)
                                                .setV3SigningEnabled(true)
                                                .setV4SigningEnabled(true)));
        assertTrue(signEx.getCause() instanceof InvalidKeyException);
        assertTrue(
                "Expected overlapping dev-release V3.1 message, got: "
                        + signEx.getCause().getMessage(),
                signEx.getCause()
                        .getMessage()
                        .contains(
                                "V3.1 signers with overlapping SDK ranges involving a"
                                        + " development-release signer"));

        // Also verify V4SchemeSigner directly refuses to V4-sign an APK whose 2nd and 3rd V3.1
        // signers overlap at a development-release boundary.
        File v31Apk =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(signerConfigs)
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true)
                                .setV4SigningEnabled(false));
        ApkSigningBlockUtils.SignerConfig v40SignerConfig =
                new ApkSigningBlockUtils.SignerConfig();
        v40SignerConfig.keyConfig = originalSigner.getKeyConfig();
        v40SignerConfig.certificates = originalSigner.getCertificates();
        v40SignerConfig.signatureAlgorithms =
                V4SchemeSigner.getSuggestedSignatureAlgorithms(
                        originalSigner.getCertificates().get(0).getPublicKey(),
                        AndroidSdkVersion.P,
                        true,
                        false);
        V4SchemeSigner.SignerConfig v4SignerConfig =
                new V4SchemeSigner.SignerConfig(
                        Collections.singletonList(v40SignerConfig),
                        null,
                        Collections.emptyList());
        try (RandomAccessFile apkRaf = new RandomAccessFile(v31Apk, "r")) {
            DataSource apkDs = DataSources.asDataSource(apkRaf);
            InvalidKeyException v4Ex =
                    assertThrows(
                            InvalidKeyException.class,
                            () ->
                                    V4SchemeSigner.generateV4Signature(
                                            RunnablesExecutor.SINGLE_THREADED,
                                            apkDs,
                                            v4SignerConfig,
                                            null));
            assertTrue(
                    "Expected overlapping dev-release V3.1 message, got: " + v4Ex.getMessage(),
                    v4Ex.getMessage()
                            .contains(
                                    "V3.1 signers with overlapping SDK ranges involving a"
                                            + " development-release signer"));
        }
    }

    @Test
    public void testV42_directV4SchemeSigner_devBoundaryBelowSdk37_throwsInvalidKeyException()
            throws Exception {
        // Direct V4SchemeSigner callers must reject a legacy-to-dev V3.1 boundary with N < 37
        // (e.g., [33, 36] non-dev + [36, MAX] dev) up front because devices <= 36 do not parse
        // V4.2 extension entries.
        ApkSigner.SignerConfig originalSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage12 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineage123 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig r1Signer =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.T,
                        lineage12);
        ApkSigner.SignerConfig r2Signer =
                getDefaultSignerConfigFromResources(
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, 36, lineage123);

        byte[] rawApkBytes = Resources.toByteArray(getClass(), "original.apk");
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
                buildV4SignerConfig(originalSigner, AndroidSdkVersion.P, Integer.MAX_VALUE);
        ApkSigningBlockUtils.SignerConfig v31LegacySc =
                buildV4SignerConfig(r1Signer, AndroidSdkVersion.T, 36);
        v31LegacySc.signingCertificateLineage = lineage12;
        ApkSigningBlockUtils.SignerConfig v31Dev36Sc =
                buildV4SignerConfig(r2Signer, 36, Integer.MAX_VALUE);
        v31Dev36Sc.signerTargetsDevRelease = true;
        v31Dev36Sc.signingCertificateLineage = lineage123;

        ApkSigningBlockUtils.SigningSchemeBlockAndDigests v31Block =
                new com.android.apksig.internal.apk.v3.V3SchemeSigner.Builder(
                                beforeCentralDir,
                                centralDir,
                                DataSources.asDataSource(eocdBuf.slice()),
                                Arrays.asList(v31LegacySc, v31Dev36Sc))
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
        File apkFile = mTemporaryFolder.newFile();
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(apkFile)) {
            beforeCentralDir.feed(
                    0, beforeCentralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            out.write(apkSigningBlock);
            centralDir.feed(
                    0, centralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            byte[] eocdBytes = new byte[updatedEocd.remaining()];
            updatedEocd.get(eocdBytes);
            out.write(eocdBytes);
        }

        V4SchemeSigner.SignerConfig v4SignerConfig =
                new V4SchemeSigner.SignerConfig(
                        Collections.singletonList(v30Sc),
                        Collections.singletonList(v31LegacySc),
                        Collections.singletonList(
                                new V4SchemeSigner.ExtensionEntryConfig(
                                        V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                                        36,
                                        Integer.MAX_VALUE,
                                        V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE,
                                        Collections.singletonList(v31Dev36Sc))));
        try (RandomAccessFile apkRaf = new RandomAccessFile(apkFile, "r")) {
            DataSource apkDs = DataSources.asDataSource(apkRaf);
            InvalidKeyException ex =
                    assertThrows(
                            InvalidKeyException.class,
                            () ->
                                    V4SchemeSigner.generateV4Signature(
                                            RunnablesExecutor.SINGLE_THREADED,
                                            apkDs,
                                            v4SignerConfig,
                                            null));
            assertTrue(
                    "Expected overlapping dev-release V3.1 message, got: " + ex.getMessage(),
                    ex.getMessage()
                            .contains(
                                    "V3.1 signers with overlapping SDK ranges involving a"
                                            + " development-release signer"));
        }
    }

    @Test
    public void testV42_extensionEntryConfig_rejectsReservedFlagBits() {
        V4SchemeSigner.ExtensionEntryConfig noFlags =
                new V4SchemeSigner.ExtensionEntryConfig(
                        V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        38,
                        Integer.MAX_VALUE,
                        0,
                        Collections.emptyList());
        assertEquals(0, noFlags.flags);

        V4SchemeSigner.ExtensionEntryConfig devFlags =
                new V4SchemeSigner.ExtensionEntryConfig(
                        V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE,
                        Collections.emptyList());
        assertEquals(V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE, devFlags.flags);

        for (int badFlags : new int[] {0x2, 0x3, 0x80000000}) {
            assertThrows(
                    IllegalArgumentException.class,
                    () ->
                            new V4SchemeSigner.ExtensionEntryConfig(
                                    V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                                    38,
                                    Integer.MAX_VALUE,
                                    badFlags,
                                    Collections.emptyList()));
        }
    }

    @Test
    public void testV42_directV4SchemeSigner_sameCertV31LegacyAndDevDisambiguation()
            throws Exception {
        // Build an APK with a V3.0 signer and a V3.1 block where the SAME certificate appears as
        // both a non-dev signer [33, 37] (SHA-256 digest) and a dev-release signer [37, MAX]
        // (SHA-512 digest). Direct V4SchemeSigner calls must:
        // (a) disambiguate each signer's digest by dev-release flag when minSdkVersion > 0;
        // (b) fail closed when v41Config leaves minSdkVersion unset (<= 0).
        ApkSigner.SignerConfig originalSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage12 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig rotatedSigner =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        false,
                        AndroidSdkVersion.T,
                        lineage12);

        byte[] rawApkBytes = Resources.toByteArray(getClass(), "original.apk");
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
                buildV4SignerConfig(originalSigner, AndroidSdkVersion.P, Integer.MAX_VALUE);
        ApkSigningBlockUtils.SignerConfig v31LegacySc =
                buildV4SignerConfig(rotatedSigner, AndroidSdkVersion.T, AndroidSdkVersion.C);
        v31LegacySc.signatureAlgorithms =
                Collections.singletonList(SignatureAlgorithm.RSA_PKCS1_V1_5_WITH_SHA256);
        v31LegacySc.signingCertificateLineage = lineage12;

        ApkSigningBlockUtils.SignerConfig v31DevSc =
                buildV4SignerConfig(rotatedSigner, AndroidSdkVersion.C, Integer.MAX_VALUE);
        v31DevSc.signerTargetsDevRelease = true;
        v31DevSc.signatureAlgorithms =
                Collections.singletonList(SignatureAlgorithm.RSA_PKCS1_V1_5_WITH_SHA512);
        v31DevSc.signingCertificateLineage = lineage12;

        ApkSigningBlockUtils.SigningSchemeBlockAndDigests v31Block =
                new com.android.apksig.internal.apk.v3.V3SchemeSigner.Builder(
                                beforeCentralDir,
                                centralDir,
                                DataSources.asDataSource(eocdBuf.slice()),
                                Arrays.asList(v31LegacySc, v31DevSc))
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
        byte[] expectedLegacyDigest =
                v31Block.digestInfo.get(ContentDigestAlgorithm.CHUNKED_SHA256);
        byte[] expectedDevDigest = v31Block.digestInfo.get(ContentDigestAlgorithm.CHUNKED_SHA512);
        assertNotNull(expectedLegacyDigest);
        assertNotNull(expectedDevDigest);
        assertFalse(Arrays.equals(expectedLegacyDigest, expectedDevDigest));

        byte[] apkSigningBlock =
                ApkSigningBlockUtils.generateApkSigningBlock(
                        Arrays.asList(v30Block.signingSchemeBlock, v31Block.signingSchemeBlock));
        ByteBuffer updatedEocd = eocdBuf.duplicate();
        updatedEocd.order(java.nio.ByteOrder.LITTLE_ENDIAN);
        com.android.apksig.internal.zip.ZipUtils.setZipEocdCentralDirectoryOffset(
                updatedEocd, zipSections.getZipCentralDirectoryOffset() + apkSigningBlock.length);
        File apkFile = mTemporaryFolder.newFile();
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(apkFile)) {
            beforeCentralDir.feed(
                    0, beforeCentralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            out.write(apkSigningBlock);
            centralDir.feed(
                    0, centralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            byte[] eocdBytes = new byte[updatedEocd.remaining()];
            updatedEocd.get(eocdBytes);
            out.write(eocdBytes);
        }

        try (RandomAccessFile apkRaf = new RandomAccessFile(apkFile, "r")) {
            DataSource apkDs = DataSources.asDataSource(apkRaf);

            // (a) With minSdkVersion > 0 on v41Config, non-dev legacy V4.1 gets the SHA-256
            // digest and the dev-flagged 0x1b93ad61 extension entry gets the SHA-512 digest.
            V4SchemeSigner.SignerConfig disambiguatedConfig =
                    new V4SchemeSigner.SignerConfig(
                            Collections.singletonList(v30Sc),
                            Collections.singletonList(v31LegacySc),
                            Collections.singletonList(
                                    new V4SchemeSigner.ExtensionEntryConfig(
                                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                                            AndroidSdkVersion.C,
                                            Integer.MAX_VALUE,
                                            V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE,
                                            Collections.singletonList(v31DevSc))));
            Pair<V4Signature, byte[]> signed =
                    V4SchemeSigner.generateV4Signature(
                            RunnablesExecutor.SINGLE_THREADED, apkDs, disambiguatedConfig, null);
            V4Signature v4Sig = signed.getFirst();
            V4Signature.SigningInfos signingInfos =
                    V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos);
            assertEquals(1, signingInfos.signingInfoBlocks.length);
            V4Signature.SigningInfo legacyV41Info =
                    V4Signature.SigningInfo.fromByteArray(
                            signingInfos.signingInfoBlocks[0].signingInfo);
            assertArrayEquals(expectedLegacyDigest, legacyV41Info.apkDigest);

            assertNotNull(v4Sig.extensionRegion);
            V4ExtensionRegion.ParseResult parsedExt =
                    V4ExtensionRegion.parse(
                            DataSources.asDataSource(ByteBuffer.wrap(v4Sig.extensionRegion)), 0);
            assertTrue(parsedExt.isPresent());
            assertEquals(1, parsedExt.entries.size());
            V4ExtensionRegion.EntryV1 devEntry =
                    (V4ExtensionRegion.EntryV1) parsedExt.entries.get(0);
            assertEquals(V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID, devEntry.blockId);
            assertEquals(V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE, devEntry.flags);
            assertEquals(1, devEntry.signingInfos.size());
            assertArrayEquals(expectedDevDigest, devEntry.signingInfos.get(0).apkDigest);

            // (b) With minSdkVersion <= 0 (unset) on v41Config, signing fails closed as ambiguous.
            ApkSigningBlockUtils.SignerConfig unsetV41Sc = buildV4SignerConfig(rotatedSigner, 0, 0);
            unsetV41Sc.signatureAlgorithms =
                    Collections.singletonList(SignatureAlgorithm.RSA_PKCS1_V1_5_WITH_SHA256);
            V4SchemeSigner.SignerConfig ambiguousConfig =
                    new V4SchemeSigner.SignerConfig(
                            Collections.singletonList(v30Sc),
                            Collections.singletonList(unsetV41Sc),
                            Collections.emptyList());
            InvalidKeyException ex =
                    assertThrows(
                            InvalidKeyException.class,
                            () ->
                                    V4SchemeSigner.generateV4Signature(
                                            RunnablesExecutor.SINGLE_THREADED,
                                            apkDs,
                                            ambiguousConfig,
                                            null));
            assertTrue(
                    "Expected InvalidKeyException cause, got: " + ex.getCause(),
                    ex.getCause() instanceof InvalidKeyException);
            assertTrue(
                    "Expected ambiguous V3.1 signer message, got: " + ex.getCause().getMessage(),
                    ex.getCause()
                            .getMessage()
                            .contains("ambiguously matches multiple V3.1 signers"));
        }
    }

    @Test
    public void testV4_v31OnlyApkWithoutV2OrV30_throwsSignatureException() throws Exception {
        // Build an APK whose APK Signing Block contains only a V3.1 block (no V2 or V3.0).
        // Calling V4SchemeSigner.generateV4Signature with a default v4Config must throw
        // SignatureException rather than signing a 0-byte digest.
        ApkSigner.SignerConfig originalSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        SigningCertificateLineage lineage12 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig r1Signer =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, 35, lineage12);

        byte[] rawApkBytes = Resources.toByteArray(getClass(), "original.apk");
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

        ApkSigningBlockUtils.SignerConfig v31Sc =
                buildV4SignerConfig(r1Signer, 35, Integer.MAX_VALUE);
        v31Sc.signingCertificateLineage = lineage12;
        ApkSigningBlockUtils.SigningSchemeBlockAndDigests v31Block =
                new com.android.apksig.internal.apk.v3.V3SchemeSigner.Builder(
                                beforeCentralDir,
                                centralDir,
                                DataSources.asDataSource(eocdBuf.slice()),
                                Collections.singletonList(v31Sc))
                        .setBlockId(V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID)
                        .build()
                        .generateApkSignatureSchemeV3BlockAndDigests();
        byte[] apkSigningBlock =
                ApkSigningBlockUtils.generateApkSigningBlock(
                        Collections.singletonList(v31Block.signingSchemeBlock));
        ByteBuffer updatedEocd = eocdBuf.duplicate();
        updatedEocd.order(java.nio.ByteOrder.LITTLE_ENDIAN);
        com.android.apksig.internal.zip.ZipUtils.setZipEocdCentralDirectoryOffset(
                updatedEocd, zipSections.getZipCentralDirectoryOffset() + apkSigningBlock.length);
        File v31OnlyApk = mTemporaryFolder.newFile();
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(v31OnlyApk)) {
            beforeCentralDir.feed(
                    0, beforeCentralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            out.write(apkSigningBlock);
            centralDir.feed(
                    0, centralDir.size(), com.android.apksig.util.DataSinks.asDataSink(out));
            byte[] eocdBytes = new byte[updatedEocd.remaining()];
            updatedEocd.get(eocdBytes);
            out.write(eocdBytes);
        }

        ApkSigningBlockUtils.SignerConfig defaultV4Config =
                buildV4SignerConfig(originalSigner, AndroidSdkVersion.P, Integer.MAX_VALUE);
        V4SchemeSigner.SignerConfig v4SignerConfig =
                new V4SchemeSigner.SignerConfig(
                        Collections.singletonList(defaultV4Config),
                        Collections.emptyList(),
                        Collections.emptyList());
        try (RandomAccessFile apkRaf = new RandomAccessFile(v31OnlyApk, "r")) {
            DataSource apkDs = DataSources.asDataSource(apkRaf);
            InvalidKeyException ex =
                    assertThrows(
                            InvalidKeyException.class,
                            () ->
                                    V4SchemeSigner.generateV4Signature(
                                            RunnablesExecutor.SINGLE_THREADED,
                                            apkDs,
                                            v4SignerConfig,
                                            null));
            assertTrue(
                    "Expected SignatureException cause, got: " + ex.getCause(),
                    ex.getCause() instanceof SignatureException);
            assertTrue(
                    "Expected missing V2/V3.0 digest message, got: " + ex.getCause().getMessage(),
                    ex.getCause().getMessage().contains("without a V2 or V3.0 content digest"));
        }
    }

    @Test
    public void testV42_multipleV31Signers_twoArgProduceV4SignaturePointsToArtifactsAndReturnsWarnings()
            throws Exception {
        SigningCertificateLineage lineage12 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME);
        SigningCertificateLineage lineage123 =
                Resources.toSigningCertificateLineage(
                        ApkSignerTest.class, LINEAGE_RSA_2048_3_SIGNERS_RESOURCE_NAME);
        ApkSigner.SignerConfig originalSigner =
                getDefaultSignerConfigFromResources(FIRST_RSA_2048_SIGNER_RESOURCE_NAME);
        ApkSigner.SignerConfig r1At35 =
                getDefaultSignerConfigFromResources(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME, false, 35, lineage12);
        ApkSigner.SignerConfig r2At39 =
                getDefaultSignerConfigFromResources(
                        THIRD_RSA_2048_SIGNER_RESOURCE_NAME, false, 39, lineage123);

        File signedApk =
                sign(
                        "original.apk",
                        new ApkSigner.Builder(Arrays.asList(originalSigner, r1At35, r2At39))
                                .setV1SigningEnabled(true)
                                .setV2SigningEnabled(true)
                                .setV3SigningEnabled(true)
                                .setV4SigningEnabled(false));

        DefaultApkSignerEngine.SignerConfig engineOrig =
                new DefaultApkSignerEngine.SignerConfig.Builder(
                                "orig",
                                originalSigner.getKeyConfig(),
                                originalSigner.getCertificates())
                        .build();
        DefaultApkSignerEngine.SignerConfig engineR1 =
                new DefaultApkSignerEngine.SignerConfig.Builder(
                                "r1",
                                r1At35.getKeyConfig(),
                                r1At35.getCertificates())
                        .setLineageForMinSdkVersion(lineage12, 35)
                        .build();
        DefaultApkSignerEngine.SignerConfig engineR2 =
                new DefaultApkSignerEngine.SignerConfig.Builder(
                                "r2",
                                r2At39.getKeyConfig(),
                                r2At39.getCertificates())
                        .setLineageForMinSdkVersion(lineage123, 39)
                        .build();
        DefaultApkSignerEngine engine =
                new DefaultApkSignerEngine.Builder(
                                Arrays.asList(engineOrig, engineR1, engineR2),
                                AndroidSdkVersion.N)
                        .setV1SigningEnabled(false)
                        .setV2SigningEnabled(true)
                        .setV3SigningEnabled(true)
                        .build();

        try (RandomAccessFile apkRaf = new RandomAccessFile(signedApk, "r")) {
            DataSource apkDs = DataSources.asDataSource(apkRaf);
            SignatureException ex =
                    assertThrows(
                            SignatureException.class,
                            () -> engine.produceV4Signature(apkDs, new ByteArrayOutputStream()));
            assertTrue(
                    "Expected produceV4SignatureArtifacts guidance, got: " + ex.getMessage(),
                    ex.getMessage().contains("produceV4SignatureArtifacts(DataSource)"));
            assertTrue(ex.getCause() instanceof InvalidKeyException);

            V4SignatureArtifacts artifacts =
                    engine.produceV4SignatureArtifacts(apkDs);
            assertTrue(artifacts.getExtensionRegion().length > 0);
            assertEquals(1, artifacts.getWarnings().size());
            assertTrue(artifacts.getWarnings().get(0).contains("0x1b93ad61"));
            assertTrue(
                    "produceV4SignatureArtifacts must not mutate engine warnings",
                    engine.getWarnings().isEmpty());
        }
    }

    /**
     * Asserts the provided {@code signedApk} contains a signature block with the expected
     * {@code byte[]} value and block ID as specified in the {@code expectedBlock}.
     */
    private static void assertSigningBlockContains(File signedApk,
            Pair<byte[], Integer> expectedBlock) throws Exception {
        try (RandomAccessFile apkFile = new RandomAccessFile(signedApk, "r")) {
            ApkUtils.ApkSigningBlock apkSigningBlock = ApkUtils.findApkSigningBlock(
                    DataSources.asDataSource(apkFile));
            List<Pair<byte[], Integer>> signatureBlocks =
                    ApkSigningBlockUtils.getApkSignatureBlocks(apkSigningBlock.getContents());
            for (Pair<byte[], Integer> signatureBlock : signatureBlocks) {
                if (signatureBlock.getSecond().equals(expectedBlock.getSecond())) {
                    if (Arrays.equals(signatureBlock.getFirst(), expectedBlock.getFirst())) {
                        return;
                    }
                }
            }
            fail(String.format(
                    "The APK signing block did not contain the expected block with ID %08x",
                    expectedBlock.getSecond()));
        }
    }

    /**
     * Asserts the provided verification {@code result} contains the expected V4 {@code signers}.
     */
    private static void assertResultContainsV4Signers(ApkVerifier.Result result, String... signers)
            throws Exception {
        assertTrue(result.isVerified());
        assertTrue(result.isVerifiedUsingV4Scheme());
        List<X509Certificate> expectedSigners = new ArrayList<>();
        for (String signer : signers) {
            ApkSigner.SignerConfig signerConfig = getDefaultSignerConfigFromResources(signer);
            expectedSigners.addAll(signerConfig.getCertificates());
        }
        List<X509Certificate> v4Signers = new ArrayList<>();
        for (ApkVerifier.Result.V4SchemeSignerInfo signer : result.getV4SchemeSigners()) {
            v4Signers.addAll(signer.getCertificates());
        }
        for (ApkVerifier.Result.V42EntryInfo entry : result.getV42Entries()) {
            for (ApkVerifier.Result.V4SchemeSignerInfo signer : entry.getSigners()) {
                v4Signers.addAll(signer.getCertificates());
            }
        }
        assertTrue("Expected V4 signers: " + getAllSubjectNamesFrom(expectedSigners)
                        + ", actual V4 signers: " + getAllSubjectNamesFrom(v4Signers),
                v4Signers.containsAll(expectedSigners));
    }

    /**
     * Asserts the provided {@code result} contains the expected {@code signer} targeting
     * {@code minSdkVersion} as the minimum version for rotation.
     */
    static void assertV31SignerTargetsMinApiLevel(ApkVerifier.Result result, String signer,
        int minSdkVersion) throws Exception {
        assertTrue(result.isVerifiedUsingV31Scheme());
        ApkSigner.SignerConfig expectedSignerConfig = getDefaultSignerConfigFromResources(signer);
        StringBuilder errorMessage = new StringBuilder();

        boolean signerTargetsDevRelease = false;
        if (minSdkVersion == V3SchemeConstants.DEV_RELEASE) {
            minSdkVersion = V3SchemeConstants.PROD_RELEASE;
            signerTargetsDevRelease = true;
        }

        for (V3SchemeSignerInfo signerConfig : result.getV31SchemeSigners()) {
            if (signerConfig.getCertificates()
                .containsAll(expectedSignerConfig.getCertificates())) {
                // The V3.1 signature scheme allows the same signer to target multiple SDK versions
                // with different capabilities in the lineage, so save the current error message
                // in case no subsequent instances of this signer target the specified SDK version.
                if (minSdkVersion != signerConfig.getMinSdkVersion()) {
                    if (errorMessage.length() > 0) {
                        errorMessage.append(System.getProperty("line.separator"));
                    }
                    errorMessage.append(
                            "The signer, " + getAllSubjectNamesFrom(signerConfig.getCertificates())
                                    + ", is expected to target SDK version " + minSdkVersion
                                    + ", instead it is targeting "
                                    + signerConfig.getMinSdkVersion());
                } else if (signerTargetsDevRelease
                        && !signerConfig.getRotationTargetsDevRelease()) {
                    if (errorMessage.length() > 0) {
                        errorMessage.append(System.getProperty("line.separator"));
                    }
                    errorMessage.append(
                            "The signer, " + getAllSubjectNamesFrom(signerConfig.getCertificates())
                                    + ", is targeting a development release, " + minSdkVersion
                                    + ", but the attribute to target a development release is not"
                                    + " set");
                } else {
                    return;
                }
            }
        }
        fail("Did not find the expected signer, " + getAllSubjectNamesFrom(
            expectedSignerConfig.getCertificates()) + ": " + errorMessage);
    }

    /**
     * Returns the V3.1 signer from the provided {@code result} targeting the specified {@code
     * targetSdkVersion}.
     */
    private V3SchemeSignerInfo getV31SignerTargetingSdkVersion(ApkVerifier.Result result,
            int targetSdkVersion) throws Exception {
        boolean signerTargetsDevRelease = false;
        if (targetSdkVersion == V3SchemeConstants.DEV_RELEASE) {
            targetSdkVersion = V3SchemeConstants.PROD_RELEASE;
            signerTargetsDevRelease = true;
        }
        for (V3SchemeSignerInfo signer : result.getV31SchemeSigners()) {
            if (signer.getMinSdkVersion() == targetSdkVersion) {
                // If a signer is targeting a development release and another signer is targeting
                // the most recent production release, then both could be targeting the same SDK
                // version.
                if (signerTargetsDevRelease != signer.getRotationTargetsDevRelease()) {
                    continue;
                }
                return signer;
            }
        }
        fail("No V3.1 signer found targeting min SDK version " + targetSdkVersion
                + ", dev release: " + signerTargetsDevRelease);
        return null;
    }

    private static boolean resourceZipFileContains(String resourceName, String zipEntryName)
        throws IOException {
        ZipInputStream zip = new ZipInputStream(
            Resources.toInputStream(ApkSignerTest.class, resourceName));
        while (true) {
            ZipEntry entry = zip.getNextEntry();
            if (entry == null) {
                break;
            }

            if (entry.getName().equals(zipEntryName)) {
                return true;
            }
        }

        return false;
    }

    private RSAPublicKey getRSAPublicKeyFromSigningBlock(File apk, int signatureVersionId)
            throws Exception {
        int signatureVersionBlockId;
        switch (signatureVersionId) {
            case ApkSigningBlockUtils.VERSION_APK_SIGNATURE_SCHEME_V2:
                signatureVersionBlockId = V2SchemeConstants.APK_SIGNATURE_SCHEME_V2_BLOCK_ID;
                break;
            case ApkSigningBlockUtils.VERSION_APK_SIGNATURE_SCHEME_V3:
                signatureVersionBlockId = V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID;
                break;
            default:
                throw new Exception(
                        "Invalid signature version ID specified: " + signatureVersionId);
        }
        SignatureInfo signatureInfo =
                getSignatureInfoFromApk(apk, signatureVersionId, signatureVersionBlockId);
        // FORMAT:
        // * length prefixed sequence of length prefixed signers
        //   * length-prefixed signed data
        //   * V3+ only - minSDK (uint32)
        //   * V3+ only - maxSDK (uint32)
        //   * length-prefixed sequence of length-prefixed signatures:
        //   * length-prefixed bytes: public key (X.509 SubjectPublicKeyInfo, ASN.1 DER encoded)
        ByteBuffer signers =
                ApkSigningBlockUtils.getLengthPrefixedSlice(signatureInfo.signatureBlock);
        ByteBuffer signer = ApkSigningBlockUtils.getLengthPrefixedSlice(signers);
        // Since all the data is read from the signer block the signedData and signatures are
        // discarded.
        ApkSigningBlockUtils.getLengthPrefixedSlice(signer);
        // For V3+ signature version IDs discard the min / max SDKs as well
        if (signatureVersionId >= ApkSigningBlockUtils.VERSION_APK_SIGNATURE_SCHEME_V3) {
            signer.getInt();
            signer.getInt();
        }
        ApkSigningBlockUtils.getLengthPrefixedSlice(signer);
        ByteBuffer publicKey = ApkSigningBlockUtils.getLengthPrefixedSlice(signer);
        SubjectPublicKeyInfo subjectPublicKeyInfo =
                Asn1BerParser.parse(publicKey, SubjectPublicKeyInfo.class);
        ByteBuffer subjectPublicKeyBuffer = subjectPublicKeyInfo.subjectPublicKey;
        // The SubjectPublicKey is stored as a bit string in the SubjectPublicKeyInfo with the first
        // byte indicating the number of padding bits in the public key. Read this first byte to
        // allow parsing the rest of the RSAPublicKey as a sequence.
        subjectPublicKeyBuffer.get();
        return Asn1BerParser.parse(subjectPublicKeyBuffer, RSAPublicKey.class);
    }

    private static SignatureInfo getSignatureInfoFromApk(
            File apkFile, int signatureVersionId, int signatureVersionBlockId)
            throws IOException, ZipFormatException,
            ApkSigningBlockUtils.SignatureNotFoundException {
        try (RandomAccessFile f = new RandomAccessFile(apkFile, "r")) {
            DataSource apk = DataSources.asDataSource(f, 0, f.length());
            ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(apk);
            ApkSigningBlockUtils.Result result = new ApkSigningBlockUtils.Result(
                    signatureVersionId);
            return ApkSigningBlockUtils.findSignature(apk, zipSections, signatureVersionBlockId,
                    result);
        }
    }

    /**
     * Asserts that signing the specified golden input file using the provided signing configuration
     * produces output identical to the specified golden output file.
     */
    private void assertGolden(
            String inResourceName,
            String expectedOutResourceName,
            ApkSigner.Builder apkSignerBuilder)
            throws Exception {
        // Sign the provided golden input
        File out = sign(inResourceName, apkSignerBuilder);
        assertVerified(verify(out, AndroidSdkVersion.P));

        // Assert that the output is identical to the provided golden output
        if (out.length() > Integer.MAX_VALUE) {
            throw new RuntimeException("Output too large: " + out.length() + " bytes");
        }
        byte[] outData = new byte[(int) out.length()];
        try (FileInputStream fis = new FileInputStream(out)) {
            fis.read(outData);
        }
        ByteBuffer actualOutBuf = ByteBuffer.wrap(outData);

        ByteBuffer expectedOutBuf =
                ByteBuffer.wrap(Resources.toByteArray(getClass(), expectedOutResourceName));

        boolean identical = false;
        if (actualOutBuf.remaining() == expectedOutBuf.remaining()) {
            while (actualOutBuf.hasRemaining()) {
                if (actualOutBuf.get() != expectedOutBuf.get()) {
                    break;
                }
            }
            identical = !actualOutBuf.hasRemaining();
        }

        if (identical) {
            return;
        }

        if (KEEP_FAILING_OUTPUT_AS_FILES) {
            File tmp = File.createTempFile(getClass().getSimpleName(), ".apk");
            Files.copy(out.toPath(), tmp.toPath());
            fail(tmp + " differs from " + expectedOutResourceName);
        } else {
            fail("Output differs from " + expectedOutResourceName);
        }
    }

    private File sign(File inApkFile, ApkSigner.Builder apkSignerBuilder) throws Exception {
        try (RandomAccessFile apkFile = new RandomAccessFile(inApkFile, "r")) {
            DataSource in = DataSources.asDataSource(apkFile);
            return sign(in, apkSignerBuilder);
        }
    }

    private File sign(String inResourceName, ApkSigner.Builder apkSignerBuilder) throws Exception {
        DataSource in =
                DataSources.asDataSource(
                        ByteBuffer.wrap(Resources.toByteArray(getClass(), inResourceName)));
        return sign(in, apkSignerBuilder);
    }

    private File sign(DataSource in, ApkSigner.Builder apkSignerBuilder) throws Exception {
        File outFile = mTemporaryFolder.newFile();
        apkSignerBuilder.setInputApk(in).setOutputApk(outFile);

        File outFileIdSig = new File(outFile.getCanonicalPath() + ".idsig");
        apkSignerBuilder.setV4SignatureOutputFile(outFileIdSig);
        apkSignerBuilder.setV4ErrorReportingEnabled(true);

        apkSignerBuilder.build().sign();
        return outFile;
    }

    private static ApkVerifier.Result verifyForMinSdkVersion(File apk, int minSdkVersion)
            throws IOException, ApkFormatException, NoSuchAlgorithmException {
        return verify(apk, minSdkVersion);
    }

    private static ApkVerifier.Result verify(File apk, Integer minSdkVersionOverride)
            throws IOException, ApkFormatException, NoSuchAlgorithmException {
        ApkVerifier.Builder builder = new ApkVerifier.Builder(apk);
        if (minSdkVersionOverride != null) {
            builder.setMinCheckedPlatformVersion(minSdkVersionOverride);
        }
        File idSig = new File(apk.getCanonicalPath() + ".idsig");
        if (idSig.exists()) {
            builder.setV4SignatureFile(idSig);
        }
        return builder.build().verify();
    }

    private static void assertSourceStampVerified(File signedApk, ApkVerifier.Result result)
            throws ApkSigningBlockUtils.SignatureNotFoundException,
                    IOException,
                    ZipFormatException {
        SignatureInfo signatureInfo =
                getSignatureInfoFromApk(
                        signedApk,
                        ApkSigningBlockUtils.VERSION_SOURCE_STAMP,
                        SourceStampConstants.V2_SOURCE_STAMP_BLOCK_ID);
        assertNotNull(signatureInfo.signatureBlock);
        assertTrue(result.isSourceStampVerified());
    }

    private static void assertVerificationFailure(ApkVerifier.Result result, Issue expectedIssue) {
        ApkVerifierTest.assertVerificationFailure(result, expectedIssue);
    }

    private void assertFileContentsEqual(File first, File second) throws IOException {
        assertArrayEquals(Files.readAllBytes(Paths.get(first.getPath())),
                Files.readAllBytes(Paths.get(second.getPath())));
    }
}
