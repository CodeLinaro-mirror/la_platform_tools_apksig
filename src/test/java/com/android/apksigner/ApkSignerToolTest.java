/*
 * Copyright (C) 2026 The Android Open Source Project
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

package com.android.apksigner;

import static com.android.apksig.internal.util.Resources.FIRST_RSA_2048_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.LINEAGE_RSA_ML_DSA_2_SIGNERS_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.SECOND_RSA_2048_SIGNER_RESOURCE_NAME;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import com.android.apksig.ApkSigTestUtils;
import com.android.apksig.ApkSignerTest;
import com.android.apksig.internal.apk.v3.V3SchemeConstants;
import com.android.apksig.internal.apk.v4.V4ExtensionRegion;
import com.android.apksig.internal.apk.v4.V4SchemeSigner;
import com.android.apksig.internal.apk.v4.V4Signature;
import com.android.apksig.internal.util.AndroidSdkVersion;
import com.android.apksig.internal.util.Pair;
import com.android.apksig.internal.util.Resources;
import com.android.apksig.util.DataSource;
import com.android.apksig.util.DataSources;

import org.junit.After;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.PrintStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.Security;
import java.util.Collections;

@RunWith(JUnit4.class)
public class ApkSignerToolTest {
    @Rule public TemporaryFolder mTemporaryFolder = new TemporaryFolder();

    private Provider mAddedMlDsaProvider;

    @After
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

    @Test
    public void signAndVerify_hybridTargetingSdk37WithV4_printsWarningsV42EntriesAndRespectsWerr()
            throws Exception {
        enableMlDsaForTest();
        File inputApk =
                Resources.toFile(ApkSignerTest.class, "original.apk", mTemporaryFolder);
        File origKey =
                Resources.toFile(
                        ApkSignerTest.class,
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME + ".pk8",
                        mTemporaryFolder);
        File origCert =
                Resources.toFile(
                        ApkSignerTest.class,
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME + ".x509.pem",
                        mTemporaryFolder);
        File classicalKey =
                Resources.toFile(
                        ApkSignerTest.class,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME + ".pk8",
                        mTemporaryFolder);
        File classicalCert =
                Resources.toFile(
                        ApkSignerTest.class,
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME + ".x509.pem",
                        mTemporaryFolder);
        File classicalLineage =
                Resources.toFile(
                        ApkSignerTest.class,
                        LINEAGE_RSA_2048_2_SIGNERS_RESOURCE_NAME,
                        mTemporaryFolder);
        File pqcKey =
                Resources.toFile(
                        ApkSignerTest.class,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME + ".pk8",
                        mTemporaryFolder);
        File pqcCert =
                Resources.toFile(
                        ApkSignerTest.class,
                        ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME + ".x509.pem",
                        mTemporaryFolder);
        File pqcLineage =
                Resources.toFile(
                        ApkSignerTest.class,
                        LINEAGE_RSA_ML_DSA_2_SIGNERS_RESOURCE_NAME,
                        mTemporaryFolder);
        File outputApk = new File(mTemporaryFolder.getRoot(), "hybrid.apk");
        File outputIdsig = new File(outputApk.getCanonicalPath() + ".idsig");

        CliResult signResult =
                captureSign(
                        "--v1-signing-enabled",
                        "true",
                        "--v2-signing-enabled",
                        "true",
                        "--v3-signing-enabled",
                        "true",
                        "--v4-signing-enabled",
                        "true",
                        "--hybrid-min-sdk-version",
                        "37",
                        "--key",
                        origKey.getPath(),
                        "--cert",
                        origCert.getPath(),
                        "--next-signer",
                        "--key",
                        classicalKey.getPath(),
                        "--cert",
                        classicalCert.getPath(),
                        "--signer-lineage",
                        classicalLineage.getPath(),
                        "--hybrid-signer-role",
                        "classical",
                        "--next-signer",
                        "--key",
                        pqcKey.getPath(),
                        "--cert",
                        pqcCert.getPath(),
                        "--signer-lineage",
                        pqcLineage.getPath(),
                        "--hybrid-signer-role",
                        "pqc",
                        "--out",
                        outputApk.getPath(),
                        inputApk.getPath());
        assertTrue(
                "Expected SDK 37 sign-time warning in stdout, got: " + signResult.stdout,
                signResult.stdout.contains("WARNING:") && signResult.stdout.contains("SDK 37"));

        CliResult verifyVerbose =
                captureVerify(
                        "-v",
                        "--v4-signature-file",
                        outputIdsig.getPath(),
                        outputApk.getPath());
        assertEquals(0, verifyVerbose.exitCode);
        assertTrue(
                verifyVerbose.stdout.contains("Verified using v4.2 extension region: true"));
        assertTrue(
                verifyVerbose.stdout.contains(
                        "v4.2 entry: blockId=0x70e1c89f, version=1, minSdkVersion=37,"
                                + " maxSdkVersion=2147483647, flags=0x0"));
        assertTrue(verifyVerbose.stdout.contains("WARNING:"));

        CliResult verifyWerr =
                captureVerify(
                        "-Werr",
                        "--v4-signature-file",
                        outputIdsig.getPath(),
                        outputApk.getPath());
        assertEquals(1, verifyWerr.exitCode);
        assertTrue(verifyWerr.stderr.contains("WARNING:"));

        // Also verify verbose output reports TARGETS_DEV_RELEASE when targeting DEV_RELEASE.
        File devApk = new File(mTemporaryFolder.getRoot(), "hybrid-dev.apk");
        File devIdsig = new File(devApk.getCanonicalPath() + ".idsig");
        captureSign(
                "--v1-signing-enabled",
                "true",
                "--v2-signing-enabled",
                "true",
                "--v3-signing-enabled",
                "true",
                "--v4-signing-enabled",
                "true",
                "--hybrid-min-sdk-version",
                String.valueOf(V3SchemeConstants.DEV_RELEASE),
                "--key",
                origKey.getPath(),
                "--cert",
                origCert.getPath(),
                "--next-signer",
                "--key",
                classicalKey.getPath(),
                "--cert",
                classicalCert.getPath(),
                "--signer-lineage",
                classicalLineage.getPath(),
                "--hybrid-signer-role",
                "classical",
                "--next-signer",
                "--key",
                pqcKey.getPath(),
                "--cert",
                pqcCert.getPath(),
                "--signer-lineage",
                pqcLineage.getPath(),
                "--hybrid-signer-role",
                "pqc",
                "--out",
                devApk.getPath(),
                inputApk.getPath());
        CliResult devVerify =
                captureVerify("-v", "--v4-signature-file", devIdsig.getPath(), devApk.getPath());
        assertEquals("Verify stderr: " + devVerify.stderr, 0, devVerify.exitCode);
        assertTrue(
                "Expected TARGETS_DEV_RELEASE flag in stdout, got: " + devVerify.stdout,
                devVerify.stdout.contains(
                        "v4.2 entry: blockId=0x70e1c89f, version=1, minSdkVersion="
                                + V3SchemeConstants.PROD_RELEASE
                                + ", maxSdkVersion=2147483647, flags=0x1 (TARGETS_DEV_RELEASE)"));
    }

    @Test
    public void verify_legacyV4UnsupportedEntryAndCorruptedV42Entry_reportsOutputAndExitCodes()
            throws Exception {
        File inputApk =
                Resources.toFile(ApkSignerTest.class, "original.apk", mTemporaryFolder);
        File origKey =
                Resources.toFile(
                        ApkSignerTest.class,
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME + ".pk8",
                        mTemporaryFolder);
        File origCert =
                Resources.toFile(
                        ApkSignerTest.class,
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME + ".x509.pem",
                        mTemporaryFolder);
        File outputApk = new File(mTemporaryFolder.getRoot(), "legacy.apk");
        File outputIdsig = new File(outputApk.getCanonicalPath() + ".idsig");

        captureSign(
                "--v4-signing-enabled",
                "true",
                "--key",
                origKey.getPath(),
                "--cert",
                origCert.getPath(),
                "--out",
                outputApk.getPath(),
                inputApk.getPath());

        // 1. Legacy V4.0 .idsig reports v4.2 extension region: false and passes -Werr.
        CliResult legacyVerify =
                captureVerify(
                        "-v",
                        "-Werr",
                        "--v4-signature-file",
                        outputIdsig.getPath(),
                        outputApk.getPath());
        assertEquals(0, legacyVerify.exitCode);
        assertTrue(legacyVerify.stdout.contains("Verified using v4.2 extension region: false"));

        // 2. Unsupported entry_version warns on stdout (exit 0) and fails with -Werr (exit 1).
        try (RandomAccessFile raf = new RandomAccessFile(outputIdsig, "r")) {
            DataSource idsigDs = DataSources.asDataSource(raf);
            Pair<V4Signature, Long> headerPair = V4Signature.readFrom(idsigDs);
            V4Signature v4Sig = headerPair.getFirst();

            byte[] unsupportedRegion =
                    wrapUnsupportedEntry(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            2,
                            37,
                            Integer.MAX_VALUE);
            File unsupportedIdsig = mTemporaryFolder.newFile("unsupported.idsig");
            try (FileOutputStream out = new FileOutputStream(unsupportedIdsig)) {
                V4SchemeSigner.writeTreeElided(v4Sig, unsupportedRegion, out);
            }

            CliResult unsupportedVerify =
                    captureVerify(
                            "-v",
                            "--v4-signature-file",
                            unsupportedIdsig.getPath(),
                            outputApk.getPath());
            assertEquals(0, unsupportedVerify.exitCode);
            assertTrue(
                    unsupportedVerify.stdout.contains(
                            "Verified using v4.2 extension region: false"));
            assertTrue(
                    unsupportedVerify.stdout.contains("WARNING:")
                            && unsupportedVerify.stdout.contains("unsupported entry_version 2"));

            CliResult unsupportedWerr =
                    captureVerify(
                            "-Werr",
                            "--v4-signature-file",
                            unsupportedIdsig.getPath(),
                            outputApk.getPath());
            assertEquals(1, unsupportedWerr.exitCode);
            assertTrue(
                    unsupportedWerr.stderr.contains("WARNING:")
                            && unsupportedWerr.stderr.contains("unsupported entry_version 2"));

            // 3. Corrupted V4.2 entry signer fails with exit code 1 and prints per-entry ERROR.
            V4Signature.SigningInfo origInfo =
                    V4Signature.SigningInfos.fromByteArray(v4Sig.signingInfos).signingInfo;
            byte[] badSig = origInfo.signature.clone();
            badSig[0] ^= (byte) 0xFF;
            V4Signature.SigningInfo badInfo =
                    new V4Signature.SigningInfo(
                            origInfo.apkDigest,
                            origInfo.certificate,
                            origInfo.additionalData,
                            origInfo.publicKey,
                            origInfo.signatureAlgorithmId,
                            badSig);
            V4ExtensionRegion.EntryV1 badEntry =
                    new V4ExtensionRegion.EntryV1(
                            V3SchemeConstants.APK_SIGNATURE_SCHEME_V3_BLOCK_ID,
                            AndroidSdkVersion.P,
                            Integer.MAX_VALUE,
                            0,
                            Collections.singletonList(badInfo));
            File badIdsig = mTemporaryFolder.newFile("bad.idsig");
            try (FileOutputStream out = new FileOutputStream(badIdsig)) {
                V4SchemeSigner.writeTreeElided(
                        v4Sig,
                        V4ExtensionRegion.serialize(Collections.singletonList(badEntry)),
                        out);
            }
            CliResult badVerify =
                    captureVerify(
                            "-v",
                            "--v4-signature-file",
                            badIdsig.getPath(),
                            outputApk.getPath());
            assertEquals(1, badVerify.exitCode);
            assertTrue(badVerify.stderr.contains("DOES NOT VERIFY"));
            assertTrue(
                    badVerify.stderr.contains(
                            "ERROR: APK Signature Scheme v4.2 entry (blockId=0xf05368c0,"
                                    + " version=1, minSdkVersion=28, maxSdkVersion=2147483647,"
                                    + " flags=0x0) signer #1:"));
        }
    }

    private static byte[] wrapUnsupportedEntry(
            int blockId, int entryVersion, int minSdkVersion, int maxSdkVersion) {
        int payloadLen = V4ExtensionRegion.ENTRY_SELECTION_PREFIX_SIZE;
        int entryLen = 4 + payloadLen;
        ByteBuffer buf =
                ByteBuffer.allocate(entryLen + V4ExtensionRegion.EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(payloadLen);
        buf.putInt(entryVersion);
        buf.putInt(blockId);
        buf.putInt(minSdkVersion);
        buf.putInt(maxSdkVersion);
        buf.putInt(0);
        buf.putInt(entryLen);
        buf.putLong(V4ExtensionRegion.EXTENSION_REGION_MAGIC);
        return buf.array();
    }

    private static CliResult captureSign(String... args) throws Exception {
        PrintStream origOut = System.out;
        PrintStream origErr = System.err;
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(outBuf, true, StandardCharsets.UTF_8.name()));
            System.setErr(new PrintStream(errBuf, true, StandardCharsets.UTF_8.name()));
            ApkSignerTool.sign(args);
            return new CliResult(
                    0,
                    new String(outBuf.toByteArray(), StandardCharsets.UTF_8),
                    new String(errBuf.toByteArray(), StandardCharsets.UTF_8));
        } finally {
            System.setOut(origOut);
            System.setErr(origErr);
        }
    }

    private static CliResult captureVerify(String... args) throws Exception {
        PrintStream origOut = System.out;
        PrintStream origErr = System.err;
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(outBuf, true, StandardCharsets.UTF_8.name()));
            System.setErr(new PrintStream(errBuf, true, StandardCharsets.UTF_8.name()));
            int exitCode = ApkSignerTool.runVerify(args);
            return new CliResult(
                    exitCode,
                    new String(outBuf.toByteArray(), StandardCharsets.UTF_8),
                    new String(errBuf.toByteArray(), StandardCharsets.UTF_8));
        } finally {
            System.setOut(origOut);
            System.setErr(origErr);
        }
    }

    private static final class CliResult {
        final int exitCode;
        final String stdout;
        final String stderr;

        CliResult(int exitCode, String stdout, String stderr) {
            this.exitCode = exitCode;
            this.stdout = stdout;
            this.stderr = stderr;
        }
    }
}
