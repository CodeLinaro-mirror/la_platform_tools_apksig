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

package com.android.apksig.internal.apk.v4;

import static com.android.apksig.internal.apk.v3.V3SchemeConstants.APK_SIGNATURE_SCHEME_V31_BLOCK_ID;
import static com.android.apksig.internal.apk.v3.V3SchemeConstants.APK_SIGNATURE_SCHEME_V32_BLOCK_ID;
import static com.android.apksig.internal.apk.v4.V4ExtensionRegion.ENTRY_FLAG_TARGETS_DEV_RELEASE;
import static com.android.apksig.internal.apk.v4.V4ExtensionRegion.ENTRY_SELECTION_PREFIX_SIZE;
import static com.android.apksig.internal.apk.v4.V4ExtensionRegion.ENTRY_V1_PREFIX_SIZE;
import static com.android.apksig.internal.apk.v4.V4ExtensionRegion.ENTRY_VERSION_1;
import static com.android.apksig.internal.apk.v4.V4ExtensionRegion.EXTENSION_REGION_MAGIC;
import static com.android.apksig.internal.apk.v4.V4ExtensionRegion.EXTENSION_TRAILER_SIZE;
import static com.android.apksig.internal.apk.v4.V4ExtensionRegion.MAX_EXTENSION_ENTRIES;
import static com.android.apksig.internal.apk.v4.V4ExtensionRegion.MAX_EXTENSION_ENTRY_SIZE;
import static com.android.apksig.internal.apk.v4.V4ExtensionRegion.MAX_EXTENSION_REGION_SIZE;
import static com.android.apksig.internal.util.Resources.FIRST_RSA_2048_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME;
import static com.android.apksig.internal.util.Resources.SECOND_RSA_2048_SIGNER_RESOURCE_NAME;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeTrue;

import com.android.apksig.ApkSigTestUtils;
import com.android.apksig.ApkSignerTest;
import com.android.apksig.ApkVerifier;
import com.android.apksig.ApkVerifierTest;
import com.android.apksig.apk.ApkUtils;
import com.android.apksig.internal.apk.ApkSigningBlockUtils;
import com.android.apksig.internal.apk.ContentDigestAlgorithm;
import com.android.apksig.internal.apk.SignatureAlgorithm;
import com.android.apksig.internal.apk.SignatureInfo;
import com.android.apksig.internal.apk.v3.V3SchemeSigner;
import com.android.apksig.internal.apk.v3.V3SchemeVerifier;
import com.android.apksig.internal.apk.v4.V4ExtensionRegion.AbsentReason;
import com.android.apksig.internal.apk.v4.V4ExtensionRegion.Entry;
import com.android.apksig.internal.apk.v4.V4ExtensionRegion.EntryV1;
import com.android.apksig.internal.apk.v4.V4ExtensionRegion.ParseResult;
import com.android.apksig.internal.apk.v4.V4ExtensionRegion.UnsupportedEntry;
import com.android.apksig.internal.util.Pair;
import com.android.apksig.internal.util.Resources;
import com.android.apksig.util.DataSink;
import com.android.apksig.util.DataSource;
import com.android.apksig.util.DataSources;
import com.android.apksig.util.RunnablesExecutor;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;

@RunWith(JUnit4.class)
public class V4ExtensionRegionTest {

    private static V4Signature.SigningInfo createSigningInfo(int seed, int algorithmId) {
        byte[] digest = new byte[] {(byte) seed, (byte) (seed + 1), (byte) (seed + 2)};
        byte[] cert = new byte[] {0x30, (byte) seed, 0x01, 0x02};
        byte[] additionalData = new byte[0];
        byte[] pubKey = new byte[] {0x04, (byte) seed, 0x05};
        byte[] sig = new byte[] {0x06, (byte) seed, 0x07, 0x08};
        return new V4Signature.SigningInfo(
                digest, cert, additionalData, pubKey, algorithmId, sig);
    }

    private static V4Signature createLegacyV4Signature() {
        V4Signature.HashingInfo hashingInfo =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[0],
                        new byte[32]);
        V4Signature.SigningInfos signingInfos =
                new V4Signature.SigningInfos(createSigningInfo(1, 0x0103));
        return new V4Signature(
                V4Signature.CURRENT_VERSION,
                hashingInfo.toByteArray(),
                signingInfos.toByteArray());
    }

    private static byte[] buildIdsigBytes(
            V4Signature sig, byte[] tree, byte[] extensionRegionBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        sig.writeTo(out);
        V4Signature.writeBytes(out, tree);
        if (extensionRegionBytes != null) {
            out.write(extensionRegionBytes);
        }
        return out.toByteArray();
    }

    private static byte[] buildRawEntryBytes(
            int entryVersion, int blockId, int minSdkVersion, int maxSdkVersion, byte[] body) {
        return buildRawEntryBytes(
                entryVersion, blockId, minSdkVersion, maxSdkVersion, /* flags= */ 0, body);
    }

    private static byte[] buildRawEntryBytes(
            int entryVersion,
            int blockId,
            int minSdkVersion,
            int maxSdkVersion,
            int flags,
            byte[] body) {
        int bodyLen = body != null ? body.length : 0;
        ByteBuffer buf =
                ByteBuffer.allocate(ENTRY_SELECTION_PREFIX_SIZE + bodyLen)
                        .order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(entryVersion);
        buf.putInt(blockId);
        buf.putInt(minSdkVersion);
        buf.putInt(maxSdkVersion);
        buf.putInt(flags);
        if (bodyLen > 0) {
            buf.put(body);
        }
        return buf.array();
    }

    private static byte[] buildRawRegionBytes(List<byte[]> rawEntries) {
        long entriesSize = 0;
        for (byte[] entry : rawEntries) {
            entriesSize += 4L + entry.length;
        }
        ByteBuffer out =
                ByteBuffer.allocate((int) entriesSize + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        for (byte[] entry : rawEntries) {
            V4Signature.writeBytes(out, entry);
        }
        out.putInt((int) entriesSize);
        out.putLong(EXTENSION_REGION_MAGIC);
        return out.array();
    }

    private static byte[] serializeEntryV1Payload(EntryV1 entry) {
        byte[] region = V4ExtensionRegion.serialize(Collections.singletonList(entry));
        // Region layout for 1 entry: uint32 entryLen || entryBytes || 12-byte trailer.
        return Arrays.copyOfRange(region, 4, region.length - EXTENSION_TRAILER_SIZE);
    }

    @Test
    public void testRoundTrip_singleEntry() throws Exception {
        V4Signature.SigningInfo classical = createSigningInfo(10, 0x0103);
        V4Signature.SigningInfo pqc = createSigningInfo(20, 0x0901);
        EntryV1 entry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        0,
                        Arrays.asList(classical, pqc));

        byte[] regionBytes = V4ExtensionRegion.serialize(Collections.singletonList(entry));
        byte[] wireEntryPrefix =
                Arrays.copyOfRange(regionBytes, 4, 4 + ENTRY_V1_PREFIX_SIZE);
        byte[] idsigBytes = buildIdsigBytes(createLegacyV4Signature(), new byte[0], regionBytes);
        DataSource ds = DataSources.asDataSource(ByteBuffer.wrap(idsigBytes));

        Pair<V4Signature, Long> headerAndTreeEnd = V4Signature.readFrom(ds);
        ParseResult result = V4ExtensionRegion.parse(ds, headerAndTreeEnd.getSecond());

        assertTrue(result.isPresent());
        assertFalse(result.isAbsent());
        assertFalse(result.isMalformed());
        assertEquals(AbsentReason.NONE, result.absentReason);
        assertEquals(1, result.entries.size());

        assertTrue(result.entries.get(0) instanceof EntryV1);
        EntryV1 parsed = (EntryV1) result.entries.get(0);
        assertEquals(ENTRY_VERSION_1, parsed.entryVersion);
        assertEquals(APK_SIGNATURE_SCHEME_V32_BLOCK_ID, parsed.blockId);
        assertEquals(37, parsed.minSdkVersion);
        assertEquals(Integer.MAX_VALUE, parsed.maxSdkVersion);
        assertEquals(0, parsed.flags);
        assertFalse(parsed.targetsDevRelease());
        byte[] expectedPrefixBytes =
                new byte[] {
                    0x01,
                    0x00,
                    0x00,
                    0x00, // entry_version = 1
                    (byte) 0x9f,
                    (byte) 0xc8,
                    (byte) 0xe1,
                    0x70, // block_id = 0x70e1c89f
                    0x25,
                    0x00,
                    0x00,
                    0x00, // min_sdk_version = 37
                    (byte) 0xff,
                    (byte) 0xff,
                    (byte) 0xff,
                    0x7f, // max_sdk_version = INT_MAX
                    0x00,
                    0x00,
                    0x00,
                    0x00, // flags = 0
                    0x02,
                    0x00,
                    0x00,
                    0x00, // signer_count = 2
                };
        assertArrayEquals(expectedPrefixBytes, parsed.encodePrefix());
        assertArrayEquals(
                V4ExtensionRegion.buildV1PrefixBytes(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, Integer.MAX_VALUE, 0, 2),
                parsed.encodePrefix());
        assertArrayEquals(wireEntryPrefix, parsed.encodePrefix());
        assertEquals(2, parsed.signingInfos.size());
        assertArrayEquals(classical.toByteArray(), parsed.signingInfos.get(0).toByteArray());
        assertArrayEquals(pqc.toByteArray(), parsed.signingInfos.get(1).toByteArray());
    }

    @Test
    public void testRoundTrip_threeEntries() throws Exception {
        EntryV1 e1 =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        35,
                        37,
                        0,
                        Collections.singletonList(createSigningInfo(1, 0x0103)));
        EntryV1 e2 =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        38,
                        Integer.MAX_VALUE,
                        0,
                        Collections.singletonList(createSigningInfo(2, 0x0104)));
        EntryV1 e3 =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        0,
                        Arrays.asList(createSigningInfo(3, 0x0103), createSigningInfo(4, 0x0901)));

        byte[] regionBytes = V4ExtensionRegion.serialize(Arrays.asList(e1, e2, e3));
        byte[] idsigBytes =
                buildIdsigBytes(createLegacyV4Signature(), new byte[4096], regionBytes);
        DataSource ds = DataSources.asDataSource(ByteBuffer.wrap(idsigBytes));

        Pair<V4Signature, Long> headerAndTreeEnd = V4Signature.readFrom(ds);
        ParseResult result = V4ExtensionRegion.parse(ds, headerAndTreeEnd.getSecond());

        assertTrue(result.isPresent());
        assertEquals(3, result.entries.size());
        assertTrue(result.entries.get(0) instanceof EntryV1);
        assertTrue(result.entries.get(1) instanceof EntryV1);
        assertTrue(result.entries.get(2) instanceof EntryV1);
        assertEquals(APK_SIGNATURE_SCHEME_V31_BLOCK_ID, result.entries.get(0).blockId);
        assertEquals(35, result.entries.get(0).minSdkVersion);
        assertEquals(37, result.entries.get(0).maxSdkVersion);
        assertEquals(APK_SIGNATURE_SCHEME_V31_BLOCK_ID, result.entries.get(1).blockId);
        assertEquals(38, result.entries.get(1).minSdkVersion);
        assertEquals(APK_SIGNATURE_SCHEME_V32_BLOCK_ID, result.entries.get(2).blockId);
        assertEquals(2, ((EntryV1) result.entries.get(2)).signingInfos.size());
    }

    @Test
    public void testRoundTrip_nonEmptyAdditionalDataAccepted() throws Exception {
        byte[] additionalData = new byte[] {0x11, 0x22, 0x33, 0x44, 0x55};
        V4Signature.SigningInfo withAdditionalData =
                new V4Signature.SigningInfo(
                        new byte[] {1, 2, 3},
                        new byte[] {0x30, 0x01, 0x02},
                        additionalData,
                        new byte[] {0x04, 0x05},
                        0x0103,
                        new byte[] {0x06, 0x07, 0x08});
        EntryV1 entry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        0,
                        Collections.singletonList(withAdditionalData));

        byte[] regionBytes = V4ExtensionRegion.serialize(Collections.singletonList(entry));
        byte[] idsigBytes = buildIdsigBytes(createLegacyV4Signature(), new byte[0], regionBytes);
        DataSource ds = DataSources.asDataSource(ByteBuffer.wrap(idsigBytes));

        Pair<V4Signature, Long> headerAndTreeEnd = V4Signature.readFrom(ds);
        ParseResult result = V4ExtensionRegion.parse(ds, headerAndTreeEnd.getSecond());
        assertTrue(result.isPresent());
        assertEquals(1, result.entries.size());
        assertTrue(result.entries.get(0) instanceof EntryV1);
        EntryV1 parsed = (EntryV1) result.entries.get(0);
        assertEquals(1, parsed.signingInfos.size());
        assertArrayEquals(additionalData, parsed.signingInfos.get(0).additionalData);
    }

    @Test
    public void testParse_noTrailerAndShortFiles() throws Exception {
        // File without a trailer (legacy .idsig with tree).
        byte[] legacyWithTree = buildIdsigBytes(createLegacyV4Signature(), new byte[128], null);
        DataSource dsWithTree = DataSources.asDataSource(ByteBuffer.wrap(legacyWithTree));
        Pair<V4Signature, Long> parsedWithTree = V4Signature.readFrom(dsWithTree);
        ParseResult res1 = V4ExtensionRegion.parse(dsWithTree, parsedWithTree.getSecond());
        assertTrue(res1.isAbsent());
        assertFalse(res1.isMalformed());
        assertEquals(AbsentReason.NO_TRAILER, res1.absentReason);

        // Header-only .idsig (no verity_tree field at all).
        ByteArrayOutputStream headerOnlyOut = new ByteArrayOutputStream();
        createLegacyV4Signature().writeTo(headerOnlyOut);
        DataSource dsHeaderOnly =
                DataSources.asDataSource(ByteBuffer.wrap(headerOnlyOut.toByteArray()));
        Pair<V4Signature, Long> parsedHeaderOnly = V4Signature.readFrom(dsHeaderOnly);
        ParseResult res2 = V4ExtensionRegion.parse(dsHeaderOnly, parsedHeaderOnly.getSecond());
        assertTrue(res2.isAbsent());
        assertFalse(res2.isMalformed());
        assertEquals(AbsentReason.NO_TRAILER, res2.absentReason);

        // Files shorter than 12 bytes (including empty).
        for (int len : new int[] {0, 1, 8, 11}) {
            DataSource shortDs = DataSources.asDataSource(ByteBuffer.wrap(new byte[len]));
            ParseResult shortRes = V4ExtensionRegion.parse(shortDs, 0);
            assertTrue(shortRes.isAbsent());
            assertFalse(shortRes.isMalformed());
            assertEquals(AbsentReason.NO_TRAILER, shortRes.absentReason);
        }

        // Trailer with mismatched magic must return NO_TRAILER without interpreting entries_size,
        // even when entries_size holds 0 or high-bit garbage values.
        byte[] baseIdsig = buildIdsigBytes(createLegacyV4Signature(), new byte[0], null);
        long wrongMagic = EXTENSION_REGION_MAGIC ^ 1L;
        for (int garbageSize : new int[] {0, 0x80000000, 0xFFFFFFF0, 0xFFFFFFFF}) {
            ByteBuffer standaloneBuf =
                    ByteBuffer.allocate(EXTENSION_TRAILER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
            standaloneBuf.putInt(garbageSize);
            standaloneBuf.putLong(wrongMagic);
            ParseResult standaloneRes =
                    V4ExtensionRegion.parse(
                            DataSources.asDataSource(ByteBuffer.wrap(standaloneBuf.array())), 0);
            assertTrue(standaloneRes.isAbsent());
            assertFalse(standaloneRes.isMalformed());
            assertEquals(AbsentReason.NO_TRAILER, standaloneRes.absentReason);

            ByteBuffer appendedBuf =
                    ByteBuffer.allocate(baseIdsig.length + EXTENSION_TRAILER_SIZE)
                            .order(ByteOrder.LITTLE_ENDIAN);
            appendedBuf.put(baseIdsig);
            appendedBuf.putInt(garbageSize);
            appendedBuf.putLong(wrongMagic);
            ParseResult appendedRes =
                    V4ExtensionRegion.parse(
                            DataSources.asDataSource(ByteBuffer.wrap(appendedBuf.array())),
                            baseIdsig.length);
            assertTrue(appendedRes.isAbsent());
            assertFalse(appendedRes.isMalformed());
            assertEquals(AbsentReason.NO_TRAILER, appendedRes.absentReason);
        }
    }

    @Test
    public void testFramingErrors_mapToAbsentWithReason() throws Exception {
        byte[] baseIdsig = buildIdsigBytes(createLegacyV4Signature(), new byte[0], null);
        long verityTreeEnd = baseIdsig.length;

        // 1. ZERO_SIZE (entries_size == 0)
        ByteBuffer zeroSizeBuf =
                ByteBuffer.allocate(baseIdsig.length + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        zeroSizeBuf.put(baseIdsig);
        zeroSizeBuf.putInt(0);
        zeroSizeBuf.putLong(EXTENSION_REGION_MAGIC);
        ParseResult zeroRes =
                V4ExtensionRegion.parse(
                        DataSources.asDataSource(ByteBuffer.wrap(zeroSizeBuf.array())),
                        verityTreeEnd);
        assertTrue(zeroRes.isAbsent());
        assertTrue(zeroRes.isMalformed());
        assertEquals(AbsentReason.ZERO_SIZE, zeroRes.absentReason);

        // 2. TOO_LARGE (entries_size == MAX_EXTENSION_REGION_SIZE + 1, and high-bit uint32 values)
        for (int badSize :
                new int[] {
                    MAX_EXTENSION_REGION_SIZE + 1, 0x80000000, 0xFFFFFFF0, 0xFFFFFFFF
                }) {
            ByteBuffer tooLargeBuf =
                    ByteBuffer.allocate(baseIdsig.length + EXTENSION_TRAILER_SIZE)
                            .order(ByteOrder.LITTLE_ENDIAN);
            tooLargeBuf.put(baseIdsig);
            tooLargeBuf.putInt(badSize);
            tooLargeBuf.putLong(EXTENSION_REGION_MAGIC);
            ParseResult tooLargeRes =
                    V4ExtensionRegion.parse(
                            DataSources.asDataSource(ByteBuffer.wrap(tooLargeBuf.array())),
                            verityTreeEnd);
            assertTrue(tooLargeRes.isAbsent());
            assertTrue(tooLargeRes.isMalformed());
            assertEquals(AbsentReason.TOO_LARGE, tooLargeRes.absentReason);
        }

        // 3. NOT_ADJACENT (unexplained gap byte between tree and region, or entries_size > file)
        EntryV1 validEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        0,
                        Collections.singletonList(createSigningInfo(1, 0x0103)));
        byte[] validRegion = V4ExtensionRegion.serialize(Collections.singletonList(validEntry));
        ByteBuffer gapBuf =
                ByteBuffer.allocate(baseIdsig.length + 1 + validRegion.length)
                        .order(ByteOrder.LITTLE_ENDIAN);
        gapBuf.put(baseIdsig);
        gapBuf.put((byte) 0xFF);
        gapBuf.put(validRegion);
        ParseResult gapRes =
                V4ExtensionRegion.parse(
                        DataSources.asDataSource(ByteBuffer.wrap(gapBuf.array())), verityTreeEnd);
        assertTrue(gapRes.isAbsent());
        assertTrue(gapRes.isMalformed());
        assertEquals(AbsentReason.NOT_ADJACENT, gapRes.absentReason);

        // 3b. NOT_ADJACENT when entries_size > fileSize (regionStart < 0).
        ByteBuffer entriesSizeExceedsFileBuf =
                ByteBuffer.allocate(baseIdsig.length + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        entriesSizeExceedsFileBuf.put(baseIdsig);
        entriesSizeExceedsFileBuf.putInt(baseIdsig.length + 100);
        entriesSizeExceedsFileBuf.putLong(EXTENSION_REGION_MAGIC);
        ParseResult entriesSizeExceedsFileRes =
                V4ExtensionRegion.parse(
                        DataSources.asDataSource(
                                ByteBuffer.wrap(entriesSizeExceedsFileBuf.array())),
                        verityTreeEnd);
        assertTrue(entriesSizeExceedsFileRes.isAbsent());
        assertEquals(AbsentReason.NOT_ADJACENT, entriesSizeExceedsFileRes.absentReason);

        // 4. ENTRY_OVERRUN (entry outer length runs past end of region)
        ByteBuffer overrunBuf =
                ByteBuffer.allocate(baseIdsig.length + 4 + 20 + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        overrunBuf.put(baseIdsig);
        overrunBuf.putInt(21); // claims 21 bytes, only 20 present
        overrunBuf.put(new byte[20]);
        overrunBuf.putInt(24);
        overrunBuf.putLong(EXTENSION_REGION_MAGIC);
        ParseResult overrunRes =
                V4ExtensionRegion.parse(
                        DataSources.asDataSource(ByteBuffer.wrap(overrunBuf.array())),
                        verityTreeEnd);
        assertTrue(overrunRes.isAbsent());
        assertTrue(overrunRes.isMalformed());
        assertEquals(AbsentReason.ENTRY_OVERRUN, overrunRes.absentReason);

        // 4b. ENTRY_OVERRUN when entries_size is 1..3 bytes (< 4 bytes remaining in Pass 1).
        for (int partialLen : new int[] {1, 2, 3}) {
            ByteBuffer partialEntryLenBuf =
                    ByteBuffer.allocate(baseIdsig.length + partialLen + EXTENSION_TRAILER_SIZE)
                            .order(ByteOrder.LITTLE_ENDIAN);
            partialEntryLenBuf.put(baseIdsig);
            partialEntryLenBuf.put(new byte[partialLen]);
            partialEntryLenBuf.putInt(partialLen);
            partialEntryLenBuf.putLong(EXTENSION_REGION_MAGIC);
            ParseResult partialRes =
                    V4ExtensionRegion.parse(
                            DataSources.asDataSource(ByteBuffer.wrap(partialEntryLenBuf.array())),
                            verityTreeEnd);
            assertTrue(partialRes.isAbsent());
            assertEquals(AbsentReason.ENTRY_OVERRUN, partialRes.absentReason);
        }

        // 4c. ENTRY_OVERRUN when outer entryLen has high bit set (negative int32).
        ByteBuffer negEntryLenBuf =
                ByteBuffer.allocate(baseIdsig.length + 4 + 20 + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        negEntryLenBuf.put(baseIdsig);
        negEntryLenBuf.putInt(0x80000000);
        negEntryLenBuf.put(new byte[20]);
        negEntryLenBuf.putInt(24);
        negEntryLenBuf.putLong(EXTENSION_REGION_MAGIC);
        ParseResult negEntryLenRes =
                V4ExtensionRegion.parse(
                        DataSources.asDataSource(ByteBuffer.wrap(negEntryLenBuf.array())),
                        verityTreeEnd);
        assertTrue(negEntryLenRes.isAbsent());
        assertEquals(AbsentReason.ENTRY_OVERRUN, negEntryLenRes.absentReason);

        // 5. ENTRY_TOO_SHORT (entry length < 20 bytes)
        ByteBuffer shortEntryBuf =
                ByteBuffer.allocate(baseIdsig.length + 4 + 19 + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        shortEntryBuf.put(baseIdsig);
        shortEntryBuf.putInt(19);
        shortEntryBuf.put(new byte[19]);
        shortEntryBuf.putInt(23);
        shortEntryBuf.putLong(EXTENSION_REGION_MAGIC);
        ParseResult shortEntryRes =
                V4ExtensionRegion.parse(
                        DataSources.asDataSource(ByteBuffer.wrap(shortEntryBuf.array())),
                        verityTreeEnd);
        assertTrue(shortEntryRes.isAbsent());
        assertTrue(shortEntryRes.isMalformed());
        assertEquals(AbsentReason.ENTRY_TOO_SHORT, shortEntryRes.absentReason);
    }

    @Test
    public void testUnsupportedEntryVersion_skippedAndPreservesOrder() throws Exception {
        byte[] malformedBody = new byte[] {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 1};
        byte[] oversizedBody = new byte[300 * 1024]; // > MAX_EXTENSION_ENTRY_SIZE (256 KiB)
        Arrays.fill(oversizedBody, (byte) 0x5A);

        byte[] rawV2Alone =
                buildRawEntryBytes(
                        2,
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        39,
                        Integer.MAX_VALUE,
                        malformedBody);
        byte[] rawV2Oversized =
                buildRawEntryBytes(
                        2,
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        39,
                        Integer.MAX_VALUE,
                        oversizedBody);
        byte[] rawV0Empty =
                buildRawEntryBytes(0, APK_SIGNATURE_SCHEME_V31_BLOCK_ID, 40, 42, new byte[0]);

        EntryV1 v1First =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        35,
                        37,
                        0,
                        Collections.singletonList(createSigningInfo(5, 0x0103)));
        EntryV1 v1Second =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        0,
                        Collections.singletonList(createSigningInfo(6, 0x0104)));
        byte[] v1FirstRaw = serializeEntryV1Payload(v1First);
        byte[] v1SecondRaw = serializeEntryV1Payload(v1Second);

        // 1. Unsupported entry alone (malformed body is never parsed).
        byte[] aloneIdsig =
                buildIdsigBytes(
                        createLegacyV4Signature(),
                        new byte[0],
                        buildRawRegionBytes(Collections.singletonList(rawV2Alone)));
        DataSource aloneDs = DataSources.asDataSource(ByteBuffer.wrap(aloneIdsig));
        ParseResult aloneRes =
                V4ExtensionRegion.parse(aloneDs, V4Signature.readFrom(aloneDs).getSecond());
        assertTrue(aloneRes.isPresent());
        assertEquals(1, aloneRes.entries.size());
        assertTrue(aloneRes.entries.get(0) instanceof UnsupportedEntry);
        Entry parsedAlone = aloneRes.entries.get(0);
        assertEquals(2, parsedAlone.entryVersion);
        assertEquals(APK_SIGNATURE_SCHEME_V32_BLOCK_ID, parsedAlone.blockId);
        assertEquals(39, parsedAlone.minSdkVersion);
        assertEquals(Integer.MAX_VALUE, parsedAlone.maxSdkVersion);

        // 2. Oversized unsupported entry (> 256 KiB) before a v1 entry.
        byte[] beforeIdsig =
                buildIdsigBytes(
                        createLegacyV4Signature(),
                        new byte[0],
                        buildRawRegionBytes(Arrays.asList(rawV2Oversized, v1SecondRaw)));
        DataSource beforeDs = DataSources.asDataSource(ByteBuffer.wrap(beforeIdsig));
        ParseResult beforeRes =
                V4ExtensionRegion.parse(beforeDs, V4Signature.readFrom(beforeDs).getSecond());
        assertTrue(beforeRes.isPresent());
        assertEquals(2, beforeRes.entries.size());
        assertTrue(beforeRes.entries.get(0) instanceof UnsupportedEntry);
        assertEquals(2, beforeRes.entries.get(0).entryVersion);
        assertEquals(39, beforeRes.entries.get(0).minSdkVersion);
        assertTrue(beforeRes.entries.get(1) instanceof EntryV1);
        assertEquals(APK_SIGNATURE_SCHEME_V32_BLOCK_ID, beforeRes.entries.get(1).blockId);
        assertEquals(1, ((EntryV1) beforeRes.entries.get(1)).signingInfos.size());

        // 3. Unsupported entry after a v1 entry.
        byte[] afterIdsig =
                buildIdsigBytes(
                        createLegacyV4Signature(),
                        new byte[0],
                        buildRawRegionBytes(Arrays.asList(v1FirstRaw, rawV0Empty)));
        DataSource afterDs = DataSources.asDataSource(ByteBuffer.wrap(afterIdsig));
        ParseResult afterRes =
                V4ExtensionRegion.parse(afterDs, V4Signature.readFrom(afterDs).getSecond());
        assertTrue(afterRes.isPresent());
        assertEquals(2, afterRes.entries.size());
        assertTrue(afterRes.entries.get(0) instanceof EntryV1);
        assertEquals(35, afterRes.entries.get(0).minSdkVersion);
        assertTrue(afterRes.entries.get(1) instanceof UnsupportedEntry);
        assertEquals(0, afterRes.entries.get(1).entryVersion);
        assertEquals(40, afterRes.entries.get(1).minSdkVersion);
        assertEquals(42, afterRes.entries.get(1).maxSdkVersion);

        // 4. Interleaved [EntryV1, UnsupportedEntry, EntryV1] preserves exact file order and types.
        byte[] interleavedIdsig =
                buildIdsigBytes(
                        createLegacyV4Signature(),
                        new byte[0],
                        buildRawRegionBytes(Arrays.asList(v1FirstRaw, rawV2Alone, v1SecondRaw)));
        DataSource interleavedDs = DataSources.asDataSource(ByteBuffer.wrap(interleavedIdsig));
        ParseResult interleavedRes =
                V4ExtensionRegion.parse(
                        interleavedDs, V4Signature.readFrom(interleavedDs).getSecond());
        assertTrue(interleavedRes.isPresent());
        assertEquals(3, interleavedRes.entries.size());
        assertTrue(interleavedRes.entries.get(0) instanceof EntryV1);
        assertTrue(interleavedRes.entries.get(1) instanceof UnsupportedEntry);
        assertTrue(interleavedRes.entries.get(2) instanceof EntryV1);
        assertEquals(35, interleavedRes.entries.get(0).minSdkVersion);
        assertEquals(2, interleavedRes.entries.get(1).entryVersion);
        assertEquals(37, interleavedRes.entries.get(2).minSdkVersion);
        assertArrayEquals(
                v1Second.encodePrefix(), ((EntryV1) interleavedRes.entries.get(2)).encodePrefix());
    }

    @Test
    public void testEntryCountBoundaries_64And65Entries() throws Exception {
        List<EntryV1> entries64 = new ArrayList<>(MAX_EXTENSION_ENTRIES);
        for (int i = 0; i < MAX_EXTENSION_ENTRIES; i++) {
            entries64.add(
                    new EntryV1(
                            APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37 + i,
                            37 + i,
                            0,
                            Collections.singletonList(createSigningInfo(i, 0x0103))));
        }

        byte[] region64 = V4ExtensionRegion.serialize(entries64);
        byte[] idsig64 = buildIdsigBytes(createLegacyV4Signature(), new byte[0], region64);
        DataSource ds64 = DataSources.asDataSource(ByteBuffer.wrap(idsig64));
        Pair<V4Signature, Long> header64 = V4Signature.readFrom(ds64);
        ParseResult res64 = V4ExtensionRegion.parse(ds64, header64.getSecond());
        assertTrue(res64.isPresent());
        assertEquals(MAX_EXTENSION_ENTRIES, res64.entries.size());

        // 65 entries: rejected by serialize() and rejected as TOO_MANY_ENTRIES by parse().
        List<EntryV1> entries65 = new ArrayList<>(entries64);
        entries65.add(
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        200,
                        200,
                        0,
                        Collections.singletonList(createSigningInfo(99, 0x0103))));
        try {
            V4ExtensionRegion.serialize(entries65);
            fail("Expected IllegalArgumentException for 65 entries");
        } catch (IllegalArgumentException expected) {
        }

        // 64 v1 entries + 1 unsupported entry = 65 total -> TOO_MANY_ENTRIES (unsupported entries
        // count toward MAX_EXTENSION_ENTRIES).
        List<byte[]> mixed65 = new ArrayList<>(65);
        for (EntryV1 e : entries64) {
            mixed65.add(serializeEntryV1Payload(e));
        }
        mixed65.add(
                buildRawEntryBytes(2, APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 200, 200, new byte[0]));
        byte[] idsigMixed65 =
                buildIdsigBytes(
                        createLegacyV4Signature(), new byte[0], buildRawRegionBytes(mixed65));
        DataSource dsMixed65 = DataSources.asDataSource(ByteBuffer.wrap(idsigMixed65));
        ParseResult resMixed65 =
                V4ExtensionRegion.parse(dsMixed65, V4Signature.readFrom(dsMixed65).getSecond());
        assertTrue(resMixed65.isAbsent());
        assertEquals(AbsentReason.TOO_MANY_ENTRIES, resMixed65.absentReason);

        // Hand-craft a 65 unsupported-entry region to verify parse() returns TOO_MANY_ENTRIES.
        byte[] baseIdsig = buildIdsigBytes(createLegacyV4Signature(), new byte[0], null);
        int singleUnknownEntrySize = 4 + ENTRY_SELECTION_PREFIX_SIZE;
        long entriesSize65 = 65L * singleUnknownEntrySize;
        ByteBuffer buf65 =
                ByteBuffer.allocate(
                                baseIdsig.length + (int) entriesSize65 + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        buf65.put(baseIdsig);
        for (int i = 0; i < 65; i++) {
            buf65.putInt(ENTRY_SELECTION_PREFIX_SIZE);
            buf65.putInt(2); // entry_version = 2
            buf65.putInt(APK_SIGNATURE_SCHEME_V32_BLOCK_ID);
            buf65.putInt(37 + i);
            buf65.putInt(37 + i);
            buf65.putInt(0); // flags = 0
        }
        buf65.putInt((int) entriesSize65);
        buf65.putLong(EXTENSION_REGION_MAGIC);

        ParseResult res65 =
                V4ExtensionRegion.parse(
                        DataSources.asDataSource(ByteBuffer.wrap(buf65.array())),
                        baseIdsig.length);
        assertTrue(res65.isAbsent());
        assertEquals(AbsentReason.TOO_MANY_ENTRIES, res65.absentReason);
    }

    @Test
    public void testRegionSizeBoundary_1MiB() throws Exception {
        // Construct two unsupported entries whose total entries_size (including 4-byte outer
        // lengths) equals exactly MAX_EXTENSION_REGION_SIZE (1 MiB). Unsupported entries skip
        // MAX_EXTENSION_ENTRY_SIZE (256 KiB) but still count toward MAX_EXTENSION_REGION_SIZE.
        int firstEntryTotal = 512 * 1024; // 4-byte outer length + (512KB - 4) payload
        int secondEntryTotal = MAX_EXTENSION_REGION_SIZE - firstEntryTotal;
        byte[] body1 = new byte[firstEntryTotal - 4 - ENTRY_SELECTION_PREFIX_SIZE];
        byte[] body2 = new byte[secondEntryTotal - 4 - ENTRY_SELECTION_PREFIX_SIZE];
        byte[] e1 = buildRawEntryBytes(2, APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 38, 38, body1);
        byte[] e2 = buildRawEntryBytes(2, APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 39, 39, body2);

        byte[] regionExact = buildRawRegionBytes(Arrays.asList(e1, e2));
        assertEquals(MAX_EXTENSION_REGION_SIZE + EXTENSION_TRAILER_SIZE, regionExact.length);

        byte[] idsigExact = buildIdsigBytes(createLegacyV4Signature(), new byte[0], regionExact);
        DataSource dsExact = DataSources.asDataSource(ByteBuffer.wrap(idsigExact));
        Pair<V4Signature, Long> headerExact = V4Signature.readFrom(dsExact);
        ParseResult resExact = V4ExtensionRegion.parse(dsExact, headerExact.getSecond());
        assertTrue(resExact.isPresent());
        assertEquals(2, resExact.entries.size());
        assertTrue(resExact.entries.get(0) instanceof UnsupportedEntry);
        assertTrue(resExact.entries.get(1) instanceof UnsupportedEntry);

        // 1 byte over 1 MiB must be rejected by parse() as TOO_LARGE.
        byte[] e2TooBig =
                buildRawEntryBytes(
                        2, APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 39, 39, new byte[body2.length + 1]);
        byte[] idsigTooBig =
                buildIdsigBytes(
                        createLegacyV4Signature(),
                        new byte[0],
                        buildRawRegionBytes(Arrays.asList(e1, e2TooBig)));
        DataSource dsTooBig = DataSources.asDataSource(ByteBuffer.wrap(idsigTooBig));
        ParseResult resTooBig =
                V4ExtensionRegion.parse(dsTooBig, V4Signature.readFrom(dsTooBig).getSecond());
        assertTrue(resTooBig.isAbsent());
        assertEquals(AbsentReason.TOO_LARGE, resTooBig.absentReason);

        // serialize() must also reject v1 regions exceeding 1 MiB even when each entry <= 256 KiB.
        byte[] largeCert = new byte[220 * 1024];
        List<EntryV1> over1MiBEntries = new ArrayList<>(5);
        for (int i = 0; i < 5; i++) {
            V4Signature.SigningInfo largeSi =
                    new V4Signature.SigningInfo(
                            new byte[32],
                            largeCert,
                            new byte[0],
                            new byte[32],
                            0x0103,
                            new byte[64]);
            over1MiBEntries.add(
                    new EntryV1(
                            APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37 + i,
                            37 + i,
                            0,
                            Collections.singletonList(largeSi)));
        }
        try {
            V4ExtensionRegion.serialize(over1MiBEntries);
            fail("Expected IllegalArgumentException for > 1 MiB v1 region");
        } catch (IllegalArgumentException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("entries_size"));
        }
    }

    @Test
    public void testStrictV1Parsing_rejectsLeftoverBytesAndOversizedEntry() throws Exception {
        byte[] baseIdsig = buildIdsigBytes(createLegacyV4Signature(), new byte[0], null);
        V4Signature.SigningInfo si = createSigningInfo(1, 0x0103);
        byte[] siBytes = si.toByteArray();

        // 1. Leftover byte inside a SigningInfo slice.
        byte[] siWithTrailingByte = Arrays.copyOf(siBytes, siBytes.length + 1);
        int entryLen1 = ENTRY_V1_PREFIX_SIZE + 4 + siWithTrailingByte.length;
        ByteBuffer buf1 =
                ByteBuffer.allocate(baseIdsig.length + 4 + entryLen1 + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        buf1.put(baseIdsig);
        buf1.putInt(entryLen1);
        buf1.put(
                V4ExtensionRegion.buildV1PrefixBytes(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, Integer.MAX_VALUE, 0, 1));
        V4Signature.writeBytes(buf1, siWithTrailingByte);
        buf1.putInt(4 + entryLen1);
        buf1.putLong(EXTENSION_REGION_MAGIC);
        try {
            V4ExtensionRegion.parse(
                    DataSources.asDataSource(ByteBuffer.wrap(buf1.array())), baseIdsig.length);
            fail("Expected IOException for leftover bytes in SigningInfo");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("Leftover bytes in V4.2 SigningInfo"));
        }

        // 2. Leftover byte inside an Entry after signing_info[].
        int entryLen2 = ENTRY_V1_PREFIX_SIZE + 4 + siBytes.length + 1;
        ByteBuffer buf2 =
                ByteBuffer.allocate(baseIdsig.length + 4 + entryLen2 + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        buf2.put(baseIdsig);
        buf2.putInt(entryLen2);
        buf2.put(
                V4ExtensionRegion.buildV1PrefixBytes(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, Integer.MAX_VALUE, 0, 1));
        V4Signature.writeBytes(buf2, siBytes);
        buf2.put((byte) 0x00);
        buf2.putInt(4 + entryLen2);
        buf2.putLong(EXTENSION_REGION_MAGIC);
        try {
            V4ExtensionRegion.parse(
                    DataSources.asDataSource(ByteBuffer.wrap(buf2.array())), baseIdsig.length);
            fail("Expected IOException for leftover bytes in Entry");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("Leftover bytes in V4.2 entry"));
        }

        // 3. Oversized v1 entry (> MAX_EXTENSION_ENTRY_SIZE).
        int oversizedEntryLen = MAX_EXTENSION_ENTRY_SIZE + 1;
        ByteBuffer buf3 =
                ByteBuffer.allocate(
                                baseIdsig.length + 4 + oversizedEntryLen + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        buf3.put(baseIdsig);
        buf3.putInt(oversizedEntryLen);
        buf3.put(
                V4ExtensionRegion.buildV1PrefixBytes(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, Integer.MAX_VALUE, 0, 1));
        buf3.put(new byte[oversizedEntryLen - ENTRY_V1_PREFIX_SIZE]);
        buf3.putInt(4 + oversizedEntryLen);
        buf3.putLong(EXTENSION_REGION_MAGIC);
        try {
            V4ExtensionRegion.parse(
                    DataSources.asDataSource(ByteBuffer.wrap(buf3.array())), baseIdsig.length);
            fail("Expected IOException for oversized v1 entry");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("exceeds maximum"));
        }

        // 4. Version 1 entry of 20..23 bytes (passes Pass 1 >= 20 check, fails Pass 2 < 24 check).
        for (int v1ShortLen : new int[] {20, 21, 22, 23}) {
            ByteBuffer shortV1Buf =
                    ByteBuffer.allocate(baseIdsig.length + 4 + v1ShortLen + EXTENSION_TRAILER_SIZE)
                            .order(ByteOrder.LITTLE_ENDIAN);
            shortV1Buf.put(baseIdsig);
            shortV1Buf.putInt(v1ShortLen);
            shortV1Buf.putInt(ENTRY_VERSION_1);
            shortV1Buf.putInt(APK_SIGNATURE_SCHEME_V32_BLOCK_ID);
            shortV1Buf.putInt(37);
            shortV1Buf.putInt(Integer.MAX_VALUE);
            shortV1Buf.putInt(0);
            shortV1Buf.put(new byte[v1ShortLen - ENTRY_SELECTION_PREFIX_SIZE]);
            shortV1Buf.putInt(4 + v1ShortLen);
            shortV1Buf.putLong(EXTENSION_REGION_MAGIC);
            try {
                V4ExtensionRegion.parse(
                        DataSources.asDataSource(ByteBuffer.wrap(shortV1Buf.array())),
                        baseIdsig.length);
                fail("Expected IOException for short v1 entry of length " + v1ShortLen);
            } catch (IOException expected) {
                assertTrue(
                        expected.getMessage(),
                        expected.getMessage().contains("entry too short"));
            }
        }

        // 5. Version 1 entry with signer_count == 0 or huge signer_count.
        for (int badSignerCount : new int[] {0, -1, 1000}) {
            int entryLenBadCount = ENTRY_V1_PREFIX_SIZE + 4 + siBytes.length;
            ByteBuffer badCountBuf =
                    ByteBuffer.allocate(
                                    baseIdsig.length
                                            + 4
                                            + entryLenBadCount
                                            + EXTENSION_TRAILER_SIZE)
                            .order(ByteOrder.LITTLE_ENDIAN);
            badCountBuf.put(baseIdsig);
            badCountBuf.putInt(entryLenBadCount);
            badCountBuf.put(
                    V4ExtensionRegion.buildV1PrefixBytes(
                            APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            0,
                            badSignerCount));
            V4Signature.writeBytes(badCountBuf, siBytes);
            badCountBuf.putInt(4 + entryLenBadCount);
            badCountBuf.putLong(EXTENSION_REGION_MAGIC);
            try {
                V4ExtensionRegion.parse(
                        DataSources.asDataSource(ByteBuffer.wrap(badCountBuf.array())),
                        baseIdsig.length);
                fail("Expected IOException for bad signer_count " + badSignerCount);
            } catch (IOException expected) {
                assertTrue(
                        expected.getMessage(),
                        expected.getMessage().contains("Invalid V4.2 entry signer_count"));
            }
        }

        // 6. Version 1 entry with minSdkVersion > maxSdkVersion throws IOException (not
        // IllegalArgumentException).
        int entryLenMinGtMax = ENTRY_V1_PREFIX_SIZE + 4 + siBytes.length;
        ByteBuffer minGtMaxBuf =
                ByteBuffer.allocate(
                                baseIdsig.length + 4 + entryLenMinGtMax + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        minGtMaxBuf.put(baseIdsig);
        minGtMaxBuf.putInt(entryLenMinGtMax);
        minGtMaxBuf.put(
                V4ExtensionRegion.buildV1PrefixBytes(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 39, 38, 0, 1));
        V4Signature.writeBytes(minGtMaxBuf, siBytes);
        minGtMaxBuf.putInt(4 + entryLenMinGtMax);
        minGtMaxBuf.putLong(EXTENSION_REGION_MAGIC);
        try {
            V4ExtensionRegion.parse(
                    DataSources.asDataSource(ByteBuffer.wrap(minGtMaxBuf.array())),
                    baseIdsig.length);
            fail("Expected IOException for v1 entry with minSdkVersion > maxSdkVersion");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("minSdkVersion"));
        }

        // 7. Two v1 entries with overlapping SDK ranges for the same blockId still parse cleanly
        // (cross-entry overlap rules are enforced by ApkVerifier, not parse()).
        EntryV1 overlap1 =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        35,
                        38,
                        0,
                        Collections.singletonList(createSigningInfo(11, 0x0103)));
        EntryV1 overlap2 =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        38,
                        40,
                        0,
                        Collections.singletonList(createSigningInfo(12, 0x0103)));
        byte[] overlapIdsig =
                buildIdsigBytes(
                        createLegacyV4Signature(),
                        new byte[0],
                        buildRawRegionBytes(
                                Arrays.asList(
                                        serializeEntryV1Payload(overlap1),
                                        serializeEntryV1Payload(overlap2))));
        DataSource overlapDs = DataSources.asDataSource(ByteBuffer.wrap(overlapIdsig));
        ParseResult overlapRes =
                V4ExtensionRegion.parse(overlapDs, V4Signature.readFrom(overlapDs).getSecond());
        assertTrue(overlapRes.isPresent());
        assertEquals(2, overlapRes.entries.size());
        assertTrue(overlapRes.entries.get(0) instanceof EntryV1);
        assertTrue(overlapRes.entries.get(1) instanceof EntryV1);
    }

    @Test
    public void testReadFromDataSource_truncatedTreeReturnsMinusOneAndMapsToNotAdjacent()
            throws Exception {
        ByteArrayOutputStream headerOut = new ByteArrayOutputStream();
        createLegacyV4Signature().writeTo(headerOut);
        byte[] headerBytes = headerOut.toByteArray();

        EntryV1 validEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        0,
                        Collections.singletonList(createSigningInfo(1, 0x0103)));
        byte[] validRegion = V4ExtensionRegion.serialize(Collections.singletonList(validEntry));

        // Declare a verity_tree length larger than the remaining file bytes.
        ByteBuffer truncatedTreeBuf =
                ByteBuffer.allocate(headerBytes.length + 4 + validRegion.length)
                        .order(ByteOrder.LITTLE_ENDIAN);
        truncatedTreeBuf.put(headerBytes);
        truncatedTreeBuf.putInt(validRegion.length + 4096);
        truncatedTreeBuf.put(validRegion);

        DataSource ds = DataSources.asDataSource(ByteBuffer.wrap(truncatedTreeBuf.array()));
        Pair<V4Signature, Long> headerAndTreeEnd = V4Signature.readFrom(ds);
        assertEquals(-1L, headerAndTreeEnd.getSecond().longValue());

        ParseResult res = V4ExtensionRegion.parse(ds, headerAndTreeEnd.getSecond());
        assertTrue(res.isAbsent());
        assertEquals(AbsentReason.NOT_ADJACENT, res.absentReason);

        // High-bit uint32 verity_tree lengths (0x80000000, 0xFFFFFFFF) are widened as unsigned:
        // on a small file they exceed remaining bytes and return -1L -> NOT_ADJACENT.
        for (int highBitTreeLen : new int[] {0x80000000, 0xFFFFFFFF}) {
            ByteBuffer highBitBuf =
                    ByteBuffer.allocate(headerBytes.length + 4 + validRegion.length)
                            .order(ByteOrder.LITTLE_ENDIAN);
            highBitBuf.put(headerBytes);
            highBitBuf.putInt(highBitTreeLen);
            highBitBuf.put(validRegion);
            DataSource highBitDs = DataSources.asDataSource(ByteBuffer.wrap(highBitBuf.array()));
            Pair<V4Signature, Long> highBitPair = V4Signature.readFrom(highBitDs);
            assertEquals(-1L, highBitPair.getSecond().longValue());
            ParseResult highBitRes = V4ExtensionRegion.parse(highBitDs, highBitPair.getSecond());
            assertTrue(highBitRes.isAbsent());
            assertEquals(AbsentReason.NOT_ADJACENT, highBitRes.absentReason);
        }

        // On a > 2 GiB DataSource, an unsigned uint32 treeLength of 0x80000000 (2 GiB) is accepted
        // without allocating the tree and returns the exact unsigned end offset.
        ByteBuffer largeTreePrefixBuf =
                ByteBuffer.allocate(headerBytes.length + 4).order(ByteOrder.LITTLE_ENDIAN);
        largeTreePrefixBuf.put(headerBytes);
        largeTreePrefixBuf.putInt(0x80000000);
        byte[] largeTreePrefix = largeTreePrefixBuf.array();
        long unsignedTreeLen = Integer.toUnsignedLong(0x80000000);
        long virtualFileSize = largeTreePrefix.length + unsignedTreeLen;
        DataSource largeVirtualDs = createPrefixBackedDataSource(largeTreePrefix, virtualFileSize);
        Pair<V4Signature, Long> largeTreePair = V4Signature.readFrom(largeVirtualDs);
        assertEquals(virtualFileSize, largeTreePair.getSecond().longValue());

        // Header-only .idsig (omitting the 4-byte verity_tree length field) with an extension
        // region appended directly must report NOT_ADJACENT.
        ByteBuffer missingTreeLenBuf =
                ByteBuffer.allocate(headerBytes.length + validRegion.length)
                        .order(ByteOrder.LITTLE_ENDIAN);
        missingTreeLenBuf.put(headerBytes);
        missingTreeLenBuf.put(validRegion);
        DataSource missingTreeLenDs =
                DataSources.asDataSource(ByteBuffer.wrap(missingTreeLenBuf.array()));
        Pair<V4Signature, Long> missingTreeLenPair = V4Signature.readFrom(missingTreeLenDs);
        ParseResult missingTreeLenRes =
                V4ExtensionRegion.parse(missingTreeLenDs, missingTreeLenPair.getSecond());
        assertTrue(missingTreeLenRes.isAbsent());
        assertEquals(AbsentReason.NOT_ADJACENT, missingTreeLenRes.absentReason);

        // INCFS_MAX_SIGNATURE_SIZE (8096) combined cap on hashingInfo + signingInfos in
        // readFrom(DataSource):
        // (a) hashingInfo == 8097 rejected.
        DataSource hashing8097Ds = buildHeaderDataSource(8097, 0);
        try {
            V4Signature.readFrom(hashing8097Ds);
            fail("Expected IOException for hashingInfo length 8097");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("Signature is too long"));
        }

        // (b) hashingInfo (4096) + signingInfos (4001) == 8097 rejected.
        DataSource combined8097Ds = buildHeaderDataSource(4096, 4001);
        try {
            V4Signature.readFrom(combined8097Ds);
            fail("Expected IOException for combined header payload length 8097");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("Signature is too long"));
        }

        // (c) hashingInfo (4096) + signingInfos (4000) == 8096 accepted.
        DataSource combined8096Ds = buildHeaderDataSource(4096, 4000);
        Pair<V4Signature, Long> combined8096Pair = V4Signature.readFrom(combined8096Ds);
        assertEquals(4096, combined8096Pair.getFirst().hashingInfo.length);
        assertEquals(4000, combined8096Pair.getFirst().signingInfos.length);

        // (d) Huge declared hashingInfo length (0x7FFFFFFF) on a 3 GiB virtual DataSource is
        // rejected before allocating.
        ByteBuffer hugeHeaderPrefix = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
        hugeHeaderPrefix.putInt(V4Signature.CURRENT_VERSION);
        hugeHeaderPrefix.putInt(Integer.MAX_VALUE);
        DataSource hugeHeaderDs =
                createPrefixBackedDataSource(hugeHeaderPrefix.array(), 3L * 1024 * 1024 * 1024);
        try {
            V4Signature.readFrom(hugeHeaderDs);
            fail("Expected IOException for 0x7FFFFFFF hashingInfo length");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("Signature is too long"));
        }
    }

    private static DataSource buildHeaderDataSource(int hashingInfoLen, int signingInfosLen) {
        ByteBuffer buf =
                ByteBuffer.allocate(4 + 4 + hashingInfoLen + 4 + signingInfosLen)
                        .order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(V4Signature.CURRENT_VERSION);
        buf.putInt(hashingInfoLen);
        buf.position(buf.position() + hashingInfoLen);
        buf.putInt(signingInfosLen);
        buf.position(buf.position() + signingInfosLen);
        return DataSources.asDataSource(ByteBuffer.wrap(buf.array()));
    }

    private static DataSource createPrefixBackedDataSource(byte[] prefix, long reportedSize) {
        return new DataSource() {
            @Override
            public long size() {
                return reportedSize;
            }

            @Override
            public void feed(long offset, long size, DataSink sink) throws IOException {
                throw new UnsupportedOperationException();
            }

            @Override
            public ByteBuffer getByteBuffer(long offset, int size) {
                if (offset < 0 || size < 0 || offset + size > prefix.length) {
                    throw new IndexOutOfBoundsException(
                            "Unexpected read outside prefix: offset=" + offset + ", size=" + size);
                }
                return ByteBuffer.wrap(
                        Arrays.copyOfRange(prefix, (int) offset, (int) offset + size));
            }

            @Override
            public void copyTo(long offset, int size, ByteBuffer dest) {
                dest.put(getByteBuffer(offset, size));
            }

            @Override
            public DataSource slice(long offset, long size) {
                throw new UnsupportedOperationException();
            }
        };
    }

    @Test
    public void testSerialize_rejectsOverlappingSdkRangesAndOversizedV1Entry() {
        EntryV1 a =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        35,
                        38,
                        0,
                        Collections.singletonList(createSigningInfo(1, 0x0103)));
        EntryV1 b =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        38,
                        40,
                        0,
                        Collections.singletonList(createSigningInfo(2, 0x0103)));
        try {
            V4ExtensionRegion.serialize(Arrays.asList(a, b));
            fail("Expected IllegalArgumentException for overlapping SDK ranges");
        } catch (IllegalArgumentException expected) {
        }

        // Single v1 entry exceeding MAX_EXTENSION_ENTRY_SIZE (256 KiB).
        V4Signature.SigningInfo oversizedSi =
                new V4Signature.SigningInfo(
                        new byte[32],
                        new byte[MAX_EXTENSION_ENTRY_SIZE],
                        new byte[0],
                        new byte[32],
                        0x0103,
                        new byte[64]);
        EntryV1 oversizedEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        0,
                        Collections.singletonList(oversizedSi));
        try {
            V4ExtensionRegion.serialize(Collections.singletonList(oversizedEntry));
            fail("Expected IllegalArgumentException for oversized v1 entry");
        } catch (IllegalArgumentException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("exceeds maximum"));
        }
    }

    @Test
    public void testGetSignedDataV42_layout() {
        V4Signature.HashingInfo hashingInfo =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[] {1, 2, 3, 4},
                        new byte[32]);
        V4Signature.SigningInfo signingInfo = createSigningInfo(42, 0x0103);
        V4Signature.SigningInfo secondSigningInfo = createSigningInfo(43, 0x0901);
        EntryV1 entry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        0,
                        Arrays.asList(signingInfo, secondSigningInfo));
        long fileSize = 123456789L;
        byte[] entryPrefix = entry.encodePrefix();
        assertEquals(ENTRY_V1_PREFIX_SIZE, entryPrefix.length);

        byte[] legacySignedData = V4Signature.getSignedData(fileSize, hashingInfo, signingInfo);
        byte[] v42SignedData =
                V4Signature.getSignedDataV42(fileSize, hashingInfo, signingInfo, entryPrefix);

        assertEquals(legacySignedData.length + ENTRY_V1_PREFIX_SIZE, v42SignedData.length);
        // Leading bytes equal the unchanged legacy getSignedData() output.
        assertArrayEquals(
                legacySignedData, Arrays.copyOfRange(v42SignedData, 0, legacySignedData.length));
        // Leading int32 still equals legacySignedData.length (v42SignedData.length - 24).
        int leadingLength =
                ByteBuffer.wrap(v42SignedData, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        assertEquals(legacySignedData.length, leadingLength);
        assertEquals(v42SignedData.length - ENTRY_V1_PREFIX_SIZE, leadingLength);
        // Trailing 24 bytes equal the entry's encoded prefix.
        assertArrayEquals(
                entryPrefix,
                Arrays.copyOfRange(
                        v42SignedData,
                        v42SignedData.length - ENTRY_V1_PREFIX_SIZE,
                        v42SignedData.length));

        // Reject null, empty, and < 24-byte (missing signer_count) prefixes.
        for (byte[] badPrefix : new byte[][] {null, new byte[0], new byte[20], new byte[23]}) {
            try {
                V4Signature.getSignedDataV42(fileSize, hashingInfo, signingInfo, badPrefix);
                fail("Expected IllegalArgumentException for invalid entryPrefix");
            } catch (IllegalArgumentException expected) {
            }
        }

        // Future entry versions may pass a longer (> 24-byte) prefix.
        byte[] longerPrefix = new byte[28];
        Arrays.fill(longerPrefix, (byte) 0x7E);
        byte[] longerSignedData =
                V4Signature.getSignedDataV42(fileSize, hashingInfo, signingInfo, longerPrefix);
        assertEquals(legacySignedData.length + longerPrefix.length, longerSignedData.length);
        assertArrayEquals(
                legacySignedData,
                Arrays.copyOfRange(longerSignedData, 0, legacySignedData.length));
        assertArrayEquals(
                longerPrefix,
                Arrays.copyOfRange(
                        longerSignedData, legacySignedData.length, longerSignedData.length));
    }

    @Test
    public void testV4Signature_legacyParserHardeningAndEntryConstructorValidation()
            throws Exception {
        // 1. HashingInfo.fromByteArray truncated (< 5 bytes).
        for (int len : new int[] {0, 1, 4}) {
            try {
                V4Signature.HashingInfo.fromByteArray(new byte[len]);
                fail("Expected EOFException for truncated HashingInfo of length " + len);
            } catch (EOFException expected) {
            }
        }

        // 2. SigningInfo.fromByteBuffer truncated before signatureAlgorithmId.
        // 4 empty byte arrays (4 * 4 = 16 bytes) + only 3 bytes for signatureAlgorithmId.
        ByteBuffer truncatedSiBuf = ByteBuffer.allocate(19).order(ByteOrder.LITTLE_ENDIAN);
        try {
            V4Signature.SigningInfo.fromByteBuffer(truncatedSiBuf);
            fail("Expected EOFException for SigningInfo truncated before signatureAlgorithmId");
        } catch (EOFException expected) {
        }

        // 2b. SigningInfo.fromByteBuffer on a default BIG_ENDIAN ByteBuffer parses accurately,
        // advances position, and restores the caller's original ByteOrder.
        V4Signature.SigningInfo originalSi = createSigningInfo(7, 0x0103);
        byte[] encodedSi = originalSi.toByteArray();
        ByteBuffer bigEndianSiBuf = ByteBuffer.wrap(encodedSi); // default BIG_ENDIAN
        assertEquals(ByteOrder.BIG_ENDIAN, bigEndianSiBuf.order());
        V4Signature.SigningInfo parsedFromBigEndian =
                V4Signature.SigningInfo.fromByteBuffer(bigEndianSiBuf);
        assertEquals(ByteOrder.BIG_ENDIAN, bigEndianSiBuf.order());
        assertEquals(encodedSi.length, bigEndianSiBuf.position());
        assertArrayEquals(encodedSi, parsedFromBigEndian.toByteArray());

        // 2c. SigningInfos.fromByteArray with 1..3 trailing bytes after primary SigningInfo throws
        // EOFException (via SigningInfoBlock.fromByteBuffer), not BufferUnderflowException.
        for (int extraBytes : new int[] {1, 2, 3}) {
            byte[] trailingSigningInfos = Arrays.copyOf(encodedSi, encodedSi.length + extraBytes);
            try {
                V4Signature.SigningInfos.fromByteArray(trailingSigningInfos);
                fail("Expected EOFException for " + extraBytes + " trailing bytes in signingInfos");
            } catch (EOFException expected) {
            }
        }

        // 3. readBytes(ByteBuffer) with negative length or length > remaining.
        ByteBuffer negLenBuf = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(-1);
        negLenBuf.flip();
        try {
            V4Signature.readBytes(negLenBuf);
            fail("Expected EOFException for negative length in readBytes(ByteBuffer)");
        } catch (EOFException expected) {
        }
        ByteBuffer overLenBuf = ByteBuffer.allocate(6).order(ByteOrder.LITTLE_ENDIAN).putInt(10);
        overLenBuf.position(0);
        try {
            V4Signature.readBytes(overLenBuf);
            fail("Expected EOFException for length > remaining in readBytes(ByteBuffer)");
        } catch (EOFException expected) {
        }

        // 4. readFrom(InputStream) and readBytes(InputStream) hardening:
        // (a) Negative hashingInfo length throws IOException (not NegativeArraySizeException).
        ByteBuffer negStreamBuf =
                ByteBuffer.allocate(8)
                        .order(ByteOrder.LITTLE_ENDIAN)
                        .putInt(V4Signature.CURRENT_VERSION)
                        .putInt(-1);
        try {
            V4Signature.readFrom(new ByteArrayInputStream(negStreamBuf.array()));
            fail("Expected IOException for negative length in readFrom(InputStream)");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("Negative byte array length"));
        }

        // (b) 12-byte stream declaring hashingInfo length 0x40000000 throws IOException without a
        // large allocation; 8097-byte header rejected; 8096-byte header accepted.
        ByteBuffer hugeStreamBuf =
                ByteBuffer.allocate(12)
                        .order(ByteOrder.LITTLE_ENDIAN)
                        .putInt(V4Signature.CURRENT_VERSION)
                        .putInt(0x40000000)
                        .putInt(0);
        try {
            V4Signature.readFrom(new ByteArrayInputStream(hugeStreamBuf.array()));
            fail("Expected IOException for 0x40000000 hashingInfo length in readFrom(InputStream)");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("exceeds maximum"));
        }

        ByteArrayOutputStream overCapStreamOut = new ByteArrayOutputStream();
        new V4Signature(V4Signature.CURRENT_VERSION, new byte[4096], new byte[4001])
                .writeTo(overCapStreamOut);
        try {
            V4Signature.readFrom(new ByteArrayInputStream(overCapStreamOut.toByteArray()));
            fail("Expected IOException for 8097-byte combined header in readFrom(InputStream)");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("exceeds maximum"));
        }

        ByteArrayOutputStream exactCapStreamOut = new ByteArrayOutputStream();
        new V4Signature(V4Signature.CURRENT_VERSION, new byte[4096], new byte[4000])
                .writeTo(exactCapStreamOut);
        V4Signature exactCapParsed =
                V4Signature.readFrom(new ByteArrayInputStream(exactCapStreamOut.toByteArray()));
        assertEquals(4096, exactCapParsed.hashingInfo.length);
        assertEquals(4000, exactCapParsed.signingInfos.length);

        // (c) Missing or mid-body-truncated header fields throw EOFException.
        ByteBuffer versionOnlyStreamBuf =
                ByteBuffer.allocate(4)
                        .order(ByteOrder.LITTLE_ENDIAN)
                        .putInt(V4Signature.CURRENT_VERSION);
        try {
            V4Signature.readFrom(new ByteArrayInputStream(versionOnlyStreamBuf.array()));
            fail("Expected EOFException when hashingInfo is missing in readFrom(InputStream)");
        } catch (EOFException expected) {
        }

        ByteBuffer truncatedHeaderBodyBuf =
                ByteBuffer.allocate(10)
                        .order(ByteOrder.LITTLE_ENDIAN)
                        .putInt(V4Signature.CURRENT_VERSION)
                        .putInt(20)
                        .putShort((short) 0x0102);
        try {
            V4Signature.readFrom(new ByteArrayInputStream(truncatedHeaderBodyBuf.array()));
            fail("Expected EOFException for truncated hashingInfo body in readFrom(InputStream)");
        } catch (EOFException expected) {
        }

        // (d) readBytes(InputStream): clean EOF at length prefix returns null (absent verity_tree),
        // while a positive length followed by a truncated body throws EOFException without OOM.
        assertEquals(null, V4Signature.readBytes(new ByteArrayInputStream(new byte[0])));

        ByteBuffer truncatedTreeStreamBuf =
                ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putInt(0x40000000).putInt(1);
        try {
            V4Signature.readBytes(new ByteArrayInputStream(truncatedTreeStreamBuf.array()));
            fail("Expected EOFException for truncated large verity_tree in readBytes(InputStream)");
        } catch (EOFException expected) {
        }

        byte[] largeTreePayload = new byte[100 * 1024];
        Arrays.fill(largeTreePayload, (byte) 0x3C);
        ByteArrayOutputStream largeTreeOut = new ByteArrayOutputStream();
        V4Signature.writeBytes(largeTreeOut, largeTreePayload);
        assertArrayEquals(
                largeTreePayload,
                V4Signature.readBytes(new ByteArrayInputStream(largeTreeOut.toByteArray())));

        // 5. EntryV1 constructor invariants.
        try {
            new EntryV1(APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, Integer.MAX_VALUE, 0, null);
            fail("Expected IllegalArgumentException when signingInfos is null for EntryV1");
        } catch (IllegalArgumentException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("signingInfos must not be null"));
        }

        try {
            new EntryV1(
                    APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                    37,
                    Integer.MAX_VALUE,
                    0,
                    Collections.emptyList());
            fail("Expected IllegalArgumentException when signingInfos is empty for EntryV1");
        } catch (IllegalArgumentException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("at least one signer"));
        }

        try {
            new EntryV1(
                    APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                    39,
                    38,
                    0,
                    Collections.singletonList(originalSi));
            fail("Expected IllegalArgumentException when minSdkVersion > maxSdkVersion");
        } catch (IllegalArgumentException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("minSdkVersion"));
        }

        try {
            new EntryV1(
                    APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                    37,
                    Integer.MAX_VALUE,
                    0,
                    Collections.singletonList(null));
            fail("Expected IllegalArgumentException when signingInfos contains null for EntryV1");
        } catch (IllegalArgumentException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("signingInfos must not contain null"));
        }
    }

    @Test
    public void testPlaceholderDefaultSigner_sizeAndIncFsValidation() throws Exception {
        V4Signature.SigningInfo placeholder = V4Signature.SigningInfo.placeholder();
        assertEquals(
                V4ExtensionRegion.PLACEHOLDER_SIGNATURE_ALGORITHM_ID,
                placeholder.signatureAlgorithmId);
        assertEquals(0, placeholder.apkDigest.length);
        assertEquals(0, placeholder.certificate.length);
        assertEquals(0, placeholder.additionalData.length);
        assertEquals(0, placeholder.publicKey.length);
        assertEquals(0, placeholder.signature.length);

        byte[] placeholderBytes = placeholder.toByteArray();
        assertEquals(24, placeholderBytes.length);
        assertArrayEquals(new byte[24], placeholderBytes);
        // Including the 4-byte length prefix of signing_infos, the placeholder is 28 bytes.
        assertEquals(28, 4 + placeholderBytes.length);

        V4Signature.HashingInfo hashingInfo =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[0],
                        new byte[32]);
        V4Signature.SigningInfos signingInfos = new V4Signature.SigningInfos(placeholder);
        V4Signature sig =
                new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        signingInfos.toByteArray());

        ByteArrayOutputStream headerOut = new ByteArrayOutputStream();
        sig.writeTo(headerOut);
        byte[] headerBytes = headerOut.toByteArray();
        assertEquals(81, headerBytes.length);

        // Golden byte-array check for the 81-byte header:
        // version(4) + len(4) + hashingInfo(45) + len(4) + placeholder(24).
        byte[] expectedHeader = new byte[81];
        ByteBuffer expectedHeaderBuf =
                ByteBuffer.wrap(expectedHeader).order(ByteOrder.LITTLE_ENDIAN);
        expectedHeaderBuf.putInt(V4Signature.CURRENT_VERSION);
        expectedHeaderBuf.putInt(45);
        expectedHeaderBuf.putInt(V4Signature.HASHING_ALGORITHM_SHA256);
        expectedHeaderBuf.put(V4Signature.LOG2_BLOCK_SIZE_4096_BYTES);
        expectedHeaderBuf.putInt(0); // salt length
        expectedHeaderBuf.putInt(32); // rawRootHash length
        expectedHeaderBuf.position(expectedHeaderBuf.position() + 32);
        expectedHeaderBuf.putInt(24); // signingInfos length
        // Remaining 24 bytes are 0x00 (SigningInfo.placeholder()).
        assertArrayEquals(expectedHeader, headerBytes);

        validateIncFsV4Signature(headerBytes);

        // Negative checks on validateIncFsV4Signature (each asserting its specific branch):
        // 1. 129-byte additionalData rejected.
        V4Signature.SigningInfo bigAddData =
                new V4Signature.SigningInfo(
                        new byte[0], new byte[0], new byte[129], new byte[0], 0, new byte[0]);
        ByteArrayOutputStream bigAddOut = new ByteArrayOutputStream();
        new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new V4Signature.SigningInfos(bigAddData).toByteArray())
                .writeTo(bigAddOut);
        try {
            validateIncFsV4Signature(bigAddOut.toByteArray());
            fail("Expected IOException for 129-byte additionalData");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("additionalData has to be at most"));
        }

        // 2. 31-byte rawRootHash rejected.
        V4Signature.HashingInfo badHashLen =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[0],
                        new byte[31]);
        ByteArrayOutputStream badHashOut = new ByteArrayOutputStream();
        new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        badHashLen.toByteArray(),
                        signingInfos.toByteArray())
                .writeTo(badHashOut);
        try {
            validateIncFsV4Signature(badHashOut.toByteArray());
            fail("Expected IOException for 31-byte rawRootHash");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("rawRootHash has to be"));
        }

        // 3. Non-empty salt rejected.
        V4Signature.HashingInfo nonEmptySalt =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[] {1},
                        new byte[32]);
        ByteArrayOutputStream saltOut = new ByteArrayOutputStream();
        new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        nonEmptySalt.toByteArray(),
                        signingInfos.toByteArray())
                .writeTo(saltOut);
        try {
            validateIncFsV4Signature(saltOut.toByteArray());
            fail("Expected IOException for non-empty salt");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("Unsupported salt"));
        }

        // 4. > 8096-byte header rejected.
        try {
            validateIncFsV4Signature(new byte[8097]);
            fail("Expected IOException for > 8096-byte header");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("Raw signature is too small or too large"));
        }

        // 5. 48-byte input (just below the 49-byte IncFS MinSignature = 4 + 17 + 28) rejected.
        try {
            validateIncFsV4Signature(new byte[48]);
            fail("Expected IOException for < 49-byte header");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("Raw signature is too small or too large"));
        }

        // 6. Invalid version in a >= 49-byte header rejected by V4Signature.readFrom.
        byte[] badVersionBytes = Arrays.copyOf(headerBytes, headerBytes.length);
        ByteBuffer.wrap(badVersionBytes).order(ByteOrder.LITTLE_ENDIAN).putInt(0, 3);
        try {
            validateIncFsV4Signature(badVersionBytes);
            fail("Expected IOException for invalid signature version");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("Invalid signature version"));
        }

        // 7. Empty hashing_info in a >= 49-byte buffer rejected.
        ByteArrayOutputStream emptyHashingOut = new ByteArrayOutputStream();
        new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        new byte[0],
                        new V4Signature.SigningInfos(
                                        new V4Signature.SigningInfo(
                                                new byte[16],
                                                new byte[16],
                                                new byte[0],
                                                new byte[0],
                                                0,
                                                new byte[0]))
                                .toByteArray())
                .writeTo(emptyHashingOut);
        try {
            validateIncFsV4Signature(emptyHashingOut.toByteArray());
            fail("Expected IOException for empty hashing_info");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("hashing_info is empty"));
        }

        // 8. Empty signing_infos in a >= 49-byte buffer rejected.
        ByteArrayOutputStream emptySigningOut = new ByteArrayOutputStream();
        new V4Signature(V4Signature.CURRENT_VERSION, hashingInfo.toByteArray(), new byte[0])
                .writeTo(emptySigningOut);
        try {
            validateIncFsV4Signature(emptySigningOut.toByteArray());
            fail("Expected IOException for empty signing_infos");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("signing_infos is empty"));
        }

        // 9. Trailing byte after valid 81-byte header rejected.
        byte[] trailingHeader = Arrays.copyOf(headerBytes, headerBytes.length + 1);
        try {
            validateIncFsV4Signature(trailingHeader);
            fail("Expected IOException for trailing bytes in IncFS V4 signature header");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("Trailing bytes"));
        }

        // 10. signing_infos > 7 KiB (V4Signature.MAX_SIGNING_INFOS_SIZE = 7168) within <= 8096-byte
        // header rejected.
        ByteArrayOutputStream over7KibSigningOut = new ByteArrayOutputStream();
        new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new byte[V4Signature.MAX_SIGNING_INFOS_SIZE + 1])
                .writeTo(over7KibSigningOut);
        try {
            validateIncFsV4Signature(over7KibSigningOut.toByteArray());
            fail("Expected IOException for signing_infos > 7 KiB");
        } catch (IOException expected) {
            assertTrue(
                    expected.getMessage(),
                    expected.getMessage().contains("signing_infos exceeds 7 KiB"));
        }
    }

    /**
     * Port of {@code system/incremental_delivery/incfs/incfs.cpp} ({@code validateSignatureFormat})
     * and {@code android.os.incremental.IncrementalStorage#validateV4Signature(byte[])}, plus
     * additional test-only strictness checks (non-empty {@code hashing_info}/{@code signing_infos},
     * the 7 KiB {@link V4Signature#MAX_SIGNING_INFOS_SIZE} cap, and no trailing bytes after the
     * header).
     */
    private static void validateIncFsV4Signature(byte[] v4signatureBytes) throws IOException {
        if (v4signatureBytes == null || v4signatureBytes.length == 0) {
            return;
        }
        // From incfs.cpp: MinSignature = sizeof(uint32_t) + sizeof(IncFsHashingInfo) +
        // sizeof(IncFsSigningInfo) = 4 + 17 + 28 = 49; kMaxSignatureSize = 8096.
        int incfsMinSignatureSize = 4 + 17 + 28; // 49 bytes
        int incfsMaxSignatureSize = 8096;
        int incfsMaxHashSize = 32;
        int incfsMaxAddDataSize = 128;
        if (v4signatureBytes.length < incfsMinSignatureSize
                || v4signatureBytes.length > incfsMaxSignatureSize) {
            throw new IOException(
                    "Raw signature is too small or too large: " + v4signatureBytes.length);
        }

        ByteArrayInputStream stream = new ByteArrayInputStream(v4signatureBytes);
        V4Signature signature = V4Signature.readFrom(stream);
        // Additional test-only strictness checks on header framing:
        if (signature.hashingInfo == null || signature.hashingInfo.length == 0) {
            throw new IOException("hashing_info is empty");
        }
        if (signature.signingInfos == null || signature.signingInfos.length == 0) {
            throw new IOException("signing_infos is empty");
        }
        if (signature.signingInfos.length > V4Signature.MAX_SIGNING_INFOS_SIZE) {
            throw new IOException(
                    "signing_infos exceeds 7 KiB: " + signature.signingInfos.length);
        }
        if (stream.available() != 0) {
            throw new IOException("Trailing bytes in IncFS V4 signature header");
        }

        V4Signature.HashingInfo hashingInfo =
                V4Signature.HashingInfo.fromByteArray(signature.hashingInfo);
        V4Signature.SigningInfos signingInfos =
                V4Signature.SigningInfos.fromByteArray(signature.signingInfos);

        if (hashingInfo.hashAlgorithm != V4Signature.HASHING_ALGORITHM_SHA256) {
            throw new IOException("Unsupported hashAlgorithm: " + hashingInfo.hashAlgorithm);
        }
        if (hashingInfo.log2BlockSize != V4Signature.LOG2_BLOCK_SIZE_4096_BYTES) {
            throw new IOException("Unsupported log2BlockSize: " + hashingInfo.log2BlockSize);
        }
        if (hashingInfo.salt != null && hashingInfo.salt.length > 0) {
            throw new IOException("Unsupported salt: " + Arrays.toString(hashingInfo.salt));
        }
        if (hashingInfo.rawRootHash.length != incfsMaxHashSize) {
            throw new IOException("rawRootHash has to be " + incfsMaxHashSize + " bytes");
        }
        if (signingInfos.signingInfo.additionalData.length > incfsMaxAddDataSize) {
            throw new IOException(
                    "additionalData has to be at most " + incfsMaxAddDataSize + " bytes");
        }
    }

    @Test
    public void testWriteTreeElided_matchesFullOutputWithZeroTree() throws Exception {
        V4Signature sig = createLegacyV4Signature();
        byte[] tree = new byte[4096];
        Arrays.fill(tree, (byte) 0x5A);
        EntryV1 entry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        0,
                        Arrays.asList(
                                createSigningInfo(10, 0x0103), createSigningInfo(20, 0x0c01)));
        byte[] extensionRegion = V4ExtensionRegion.serialize(Collections.singletonList(entry));

        byte[] fullIdsig = buildIdsigBytes(sig, tree, extensionRegion);

        ByteArrayOutputStream headerOut = new ByteArrayOutputStream();
        sig.writeTo(headerOut);
        int headerLen = headerOut.size();

        // Replace sized_bytes(tree) in fullIdsig with uint32(0).
        ByteArrayOutputStream expectedTreeElided = new ByteArrayOutputStream();
        expectedTreeElided.write(fullIdsig, 0, headerLen);
        V4Signature.writeIntLE(expectedTreeElided, 0);
        expectedTreeElided.write(
                fullIdsig,
                headerLen + 4 + tree.length,
                fullIdsig.length - (headerLen + 4 + tree.length));

        ByteArrayOutputStream actualTreeElided = new ByteArrayOutputStream();
        V4SchemeSigner.writeTreeElided(sig, extensionRegion, actualTreeElided);
        assertArrayEquals(expectedTreeElided.toByteArray(), actualTreeElided.toByteArray());

        // Verify the tree-elided bytes parse back cleanly with V4Signature and V4ExtensionRegion.
        DataSource ds =
                DataSources.asDataSource(ByteBuffer.wrap(actualTreeElided.toByteArray()));
        Pair<V4Signature, Long> readPair = V4Signature.readFrom(ds);
        assertEquals(headerLen + 4L, readPair.getSecond().longValue());
        ParseResult parseResult = V4ExtensionRegion.parse(ds, readPair.getSecond());
        assertTrue(parseResult.isPresent());
        assertEquals(1, parseResult.entries.size());
        assertTrue(parseResult.entries.get(0) instanceof EntryV1);
        assertEquals(APK_SIGNATURE_SCHEME_V32_BLOCK_ID, parseResult.entries.get(0).blockId);

        // Null and empty extensionRegion both still emit header || uint32(0) (headerLen + 4 bytes)
        // with no trailing extension bytes.
        ByteArrayOutputStream expectedNoRegion = new ByteArrayOutputStream();
        sig.writeTo(expectedNoRegion);
        V4Signature.writeIntLE(expectedNoRegion, 0);
        byte[] expectedNoRegionBytes = expectedNoRegion.toByteArray();
        assertEquals(headerLen + 4, expectedNoRegionBytes.length);

        for (byte[] emptyOrNullRegion : new byte[][] {null, new byte[0]}) {
            ByteArrayOutputStream noRegionOut = new ByteArrayOutputStream();
            V4SchemeSigner.writeTreeElided(sig, emptyOrNullRegion, noRegionOut);
            byte[] noRegionBytes = noRegionOut.toByteArray();
            assertEquals(headerLen + 4, noRegionBytes.length);
            assertArrayEquals(expectedNoRegionBytes, noRegionBytes);

            DataSource noRegionDs = DataSources.asDataSource(ByteBuffer.wrap(noRegionBytes));
            Pair<V4Signature, Long> noRegionRead = V4Signature.readFrom(noRegionDs);
            assertEquals(headerLen + 4L, noRegionRead.getSecond().longValue());
            assertEquals(noRegionDs.size(), noRegionRead.getSecond().longValue());

            ParseResult noRegionParse =
                    V4ExtensionRegion.parse(noRegionDs, noRegionRead.getSecond());
            assertTrue(noRegionParse.isAbsent());
            assertFalse(noRegionParse.isMalformed());
            assertEquals(AbsentReason.NO_TRAILER, noRegionParse.absentReason);
        }

        // When sig carries its own extensionRegion: 2-arg writeTreeElided(sig, out) writes
        // sig.extensionRegion, whereas 3-arg writeTreeElided(sig, null/empty, out) explicitly
        // omits the extension region with no fallback.
        V4Signature sigWithRegion =
                new V4Signature(sig.version, sig.hashingInfo, sig.signingInfos, extensionRegion);

        ByteArrayOutputStream twoArgWithRegionOut = new ByteArrayOutputStream();
        V4SchemeSigner.writeTreeElided(sigWithRegion, twoArgWithRegionOut);
        assertArrayEquals(expectedTreeElided.toByteArray(), twoArgWithRegionOut.toByteArray());
        DataSource twoArgDs =
                DataSources.asDataSource(ByteBuffer.wrap(twoArgWithRegionOut.toByteArray()));
        Pair<V4Signature, Long> twoArgRead = V4Signature.readFrom(twoArgDs);
        assertEquals(headerLen + 4L, twoArgRead.getSecond().longValue());
        ParseResult twoArgParse = V4ExtensionRegion.parse(twoArgDs, twoArgRead.getSecond());
        assertTrue(twoArgParse.isPresent());
        assertEquals(1, twoArgParse.entries.size());
        assertTrue(twoArgParse.entries.get(0) instanceof EntryV1);
        assertEquals(APK_SIGNATURE_SCHEME_V32_BLOCK_ID, twoArgParse.entries.get(0).blockId);

        ByteArrayOutputStream twoArgNoRegionOut = new ByteArrayOutputStream();
        V4SchemeSigner.writeTreeElided(sig, twoArgNoRegionOut);
        assertArrayEquals(expectedNoRegionBytes, twoArgNoRegionOut.toByteArray());

        for (byte[] explicitOmit : new byte[][] {null, new byte[0]}) {
            ByteArrayOutputStream omittedOut = new ByteArrayOutputStream();
            V4SchemeSigner.writeTreeElided(sigWithRegion, explicitOmit, omittedOut);
            byte[] omittedBytes = omittedOut.toByteArray();
            assertEquals(headerLen + 4, omittedBytes.length);
            assertArrayEquals(expectedNoRegionBytes, omittedBytes);
            DataSource omittedDs = DataSources.asDataSource(ByteBuffer.wrap(omittedBytes));
            Pair<V4Signature, Long> omittedRead = V4Signature.readFrom(omittedDs);
            assertEquals(headerLen + 4L, omittedRead.getSecond().longValue());
            assertEquals(omittedDs.size(), omittedRead.getSecond().longValue());
            ParseResult omittedParse = V4ExtensionRegion.parse(omittedDs, omittedRead.getSecond());
            assertTrue(omittedParse.isAbsent());
            assertFalse(omittedParse.isMalformed());
            assertEquals(AbsentReason.NO_TRAILER, omittedParse.absentReason);
        }

        // Also verify tree-elided output with the 81-byte placeholder default signer header.
        V4Signature.HashingInfo hashingInfo =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[0],
                        new byte[32]);
        V4Signature placeholderSig =
                new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new V4Signature.SigningInfos(V4Signature.SigningInfo.placeholder())
                                .toByteArray());
        ByteArrayOutputStream placeholderTreeElided = new ByteArrayOutputStream();
        V4SchemeSigner.writeTreeElided(placeholderSig, extensionRegion, placeholderTreeElided);
        DataSource placeholderDs =
                DataSources.asDataSource(ByteBuffer.wrap(placeholderTreeElided.toByteArray()));
        Pair<V4Signature, Long> placeholderReadPair = V4Signature.readFrom(placeholderDs);
        assertEquals(81L + 4L, placeholderReadPair.getSecond().longValue());
        ParseResult placeholderParseResult =
                V4ExtensionRegion.parse(placeholderDs, placeholderReadPair.getSecond());
        assertTrue(placeholderParseResult.isPresent());
        assertEquals(1, placeholderParseResult.entries.size());
        assertTrue(placeholderParseResult.entries.get(0) instanceof EntryV1);

        // Literal golden hex vector for a minimal tree-elided stream (81-byte placeholder header +
        // 4-byte zero tree length + 68-byte 1-entry extension region = 153 bytes).
        EntryV1 minimalEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        0,
                        Collections.singletonList(V4Signature.SigningInfo.placeholder()));
        ByteArrayOutputStream minimalTreeElided = new ByteArrayOutputStream();
        V4SchemeSigner.writeTreeElided(
                placeholderSig,
                V4ExtensionRegion.serialize(Collections.singletonList(minimalEntry)),
                minimalTreeElided);
        String expectedMinimalTreeElidedHex =
                // 81-byte V4 header with placeholder default signer:
                "02000000" // version = 2
                        + "2d000000" // hashing_info size = 45
                        + "01000000" // hashAlgorithm = SHA256 (1)
                        + "0c" // log2BlockSize = 12 (4096)
                        + "00000000" // salt size = 0
                        + "20000000" // rawRootHash size = 32
                        + "0000000000000000000000000000000000000000000000000000000000000000"
                        + "18000000" // signing_infos size = 24
                        + "000000000000000000000000000000000000000000000000" // placeholder
                        // 4-byte elided verity_tree length = 0:
                        + "00000000"
                        // 68-byte V4.2 extension region (1 entry + 12-byte trailer):
                        + "34000000" // entry #1 size = 52
                        + "01000000" // entry_version = 1
                        + "9fc8e170" // block_id = 0x70e1c89f (LE)
                        + "25000000" // min_sdk_version = 37
                        + "ffffff7f" // max_sdk_version = Integer.MAX_VALUE
                        + "00000000" // flags = 0
                        + "01000000" // signer_count = 1
                        + "18000000" // SigningInfo #1 size = 24
                        + "000000000000000000000000000000000000000000000000" // SigningInfo #1
                        + "38000000" // trailer entries_size = 56 (uint32 LE)
                        + "5634534947455854"; // trailer magic "V4SIGEXT"
        StringBuilder actualHex = new StringBuilder();
        for (byte b : minimalTreeElided.toByteArray()) {
            actualHex.append(String.format("%02x", b & 0xff));
        }
        assertEquals(expectedMinimalTreeElidedHex, actualHex.toString());
    }

    @Test
    public void testGetV32SignerDigests_returnsPerSignerPreferredDigestsWithoutMerging()
            throws Exception {
        Provider conscryptProvider = ApkSigTestUtils.installMlDsaProviderIfNeeded();
        try {
            assumeTrue("ML-DSA not available", ApkSigTestUtils.isMlDsaSupported());
            DataSource apk =
                    Resources.toDataSource(
                            ApkVerifierTest.class,
                            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk");
            ApkUtils.ZipSections zipSections = ApkUtils.findZipSections(apk);

            V4SchemeSigner.HybridDigests hybridDigests =
                    V4SchemeSigner.getV32SignerDigests(apk, zipSections);
            assertNotNull(hybridDigests);

            X509Certificate expectedClassicalCert =
                    Resources.toCertificate(
                            ApkVerifierTest.class, SECOND_RSA_2048_SIGNER_RESOURCE_NAME + ".x509.pem");
            X509Certificate expectedPqcCert =
                    Resources.toCertificate(
                            ApkVerifierTest.class,
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME + ".x509.pem");

            assertArrayEquals(
                    expectedClassicalCert.getEncoded(),
                    hybridDigests.classicalCert.getEncoded());
            assertArrayEquals(
                    expectedPqcCert.getEncoded(),
                    hybridDigests.pqcCert.getEncoded());

            // The RSA-2048 signer uses CHUNKED_SHA256 (32 bytes), whereas the ML-DSA-65 signer
            // uses CHUNKED_SHA512 (64 bytes). Ensure they are not merged.
            assertEquals(32, hybridDigests.classicalDigest.length);
            assertEquals(64, hybridDigests.pqcDigest.length);
            assertFalse(Arrays.equals(hybridDigests.classicalDigest, hybridDigests.pqcDigest));

            // Cross-check against the raw V3.2 signers in the APK signing block.
            ApkSigningBlockUtils.Result v32Result =
                    new ApkSigningBlockUtils.Result(
                            ApkSigningBlockUtils.VERSION_APK_SIGNATURE_SCHEME_V32);
            SignatureInfo sigInfo =
                    ApkSigningBlockUtils.findSignature(
                            apk, zipSections, APK_SIGNATURE_SCHEME_V32_BLOCK_ID, v32Result);
            V3SchemeVerifier.parseSigners(
                    sigInfo.signatureBlock, new HashSet<ContentDigestAlgorithm>(), v32Result);
            assertEquals(2, v32Result.signers.size());
            for (ApkSigningBlockUtils.Result.SignerInfo signer : v32Result.signers) {
                assertEquals(1, signer.contentDigests.size());
                byte[] expectedDigest = signer.contentDigests.get(0).getValue();
                if (ApkSigningBlockUtils.isPqcSigner(signer.certs)) {
                    assertArrayEquals(expectedDigest, hybridDigests.pqcDigest);
                    assertArrayEquals(
                            expectedDigest,
                            hybridDigests.getDigestForCertificate(expectedPqcCert));
                } else {
                    assertArrayEquals(expectedDigest, hybridDigests.classicalDigest);
                    assertArrayEquals(
                            expectedDigest,
                            hybridDigests.getDigestForCertificate(expectedClassicalCert));
                }
            }

            // Unrelated certificate returns null.
            X509Certificate unrelatedCert =
                    Resources.toCertificate(
                            ApkVerifierTest.class, FIRST_RSA_2048_SIGNER_RESOURCE_NAME + ".x509.pem");
            assertNull(hybridDigests.getDigestForCertificate(unrelatedCert));

            // Negative case: APK with no V3.2 block fails with SignatureException.
            DataSource v3OnlyApk =
                    Resources.toDataSource(ApkVerifierTest.class, "v3-only-with-stamp.apk");
            ApkUtils.ZipSections v3OnlySections = ApkUtils.findZipSections(v3OnlyApk);
            try {
                V4SchemeSigner.getV32SignerDigests(v3OnlyApk, v3OnlySections);
                fail("Expected SignatureException when V3.2 block is absent");
            } catch (SignatureException expected) {
            }
        } finally {
            if (conscryptProvider != null) {
                Security.removeProvider(conscryptProvider.getName());
            }
        }
    }

    @Test
    public void testParseSigners_v31StandalonePqcRejectedWith31() throws Exception {
        Provider conscryptProvider = ApkSigTestUtils.installMlDsaProviderIfNeeded();
        try {
            assumeTrue("ML-DSA not available", ApkSigTestUtils.isMlDsaSupported());
            // A V3.1 block containing a standalone PQC signer (targeting SDK 37 <
            // MIN_SDK_WITH_SINGLE_PQC_SUPPORT) parsed via V3SchemeVerifier.parseSigners() with
            // VERSION_APK_SIGNATURE_SCHEME_V31 is rejected with Issue.V3_PQC_SIGNER_NOT_SUPPORTED
            // ("3.1").
            X509Certificate expectedPqcCert =
                    Resources.toCertificate(
                            ApkVerifierTest.class,
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME + ".x509.pem");
            PrivateKey mlDsaKey =
                    Resources.toPrivateKey(
                            ApkVerifierTest.class,
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME + ".pk8");
            ApkSigningBlockUtils.SignerConfig pqcV31Cfg = new ApkSigningBlockUtils.SignerConfig();
            pqcV31Cfg.keyConfig = new com.android.apksig.KeyConfig.Jca(mlDsaKey);
            pqcV31Cfg.certificates = Collections.singletonList(expectedPqcCert);
            pqcV31Cfg.signatureAlgorithms =
                    Collections.singletonList(SignatureAlgorithm.ML_DSA);
            pqcV31Cfg.minSdkVersion =
                    com.android.apksig.internal.apk.v3.V3SchemeConstants.MIN_SDK_WITH_V32_SUPPORT;
            pqcV31Cfg.maxSdkVersion = Integer.MAX_VALUE;
            DataSource dummySection = DataSources.asDataSource(ByteBuffer.allocate(64));
            Pair<byte[], Integer> v31PqcBlock =
                    new V3SchemeSigner.Builder(
                                    dummySection,
                                    dummySection,
                                    dummySection,
                                    Collections.singletonList(pqcV31Cfg))
                            .setRunnablesExecutor(RunnablesExecutor.SINGLE_THREADED)
                            .setBlockId(APK_SIGNATURE_SCHEME_V31_BLOCK_ID)
                            .build()
                            .generateApkSignatureSchemeV3BlockAndDigests()
                            .signingSchemeBlock;
            ApkSigningBlockUtils.Result v31PqcResult =
                    new ApkSigningBlockUtils.Result(
                            ApkSigningBlockUtils.VERSION_APK_SIGNATURE_SCHEME_V31);
            V3SchemeVerifier.parseSigners(
                    ByteBuffer.wrap(v31PqcBlock.getFirst()).order(ByteOrder.LITTLE_ENDIAN),
                    new HashSet<ContentDigestAlgorithm>(),
                    v31PqcResult);
            assertEquals(1, v31PqcResult.signers.size());
            assertTrue(v31PqcResult.signers.get(0).containsErrors());
            boolean foundPqcNotSupported = false;
            for (ApkVerifier.IssueWithParams err : v31PqcResult.signers.get(0).getErrors()) {
                if (err.getIssue() == ApkVerifier.Issue.V3_PQC_SIGNER_NOT_SUPPORTED) {
                    assertEquals("3.1", err.getParams()[0]);
                    foundPqcNotSupported = true;
                }
            }
            assertTrue(
                    "Expected V3_PQC_SIGNER_NOT_SUPPORTED on V3.1 standalone PQC signer",
                    foundPqcNotSupported);
        } finally {
            if (conscryptProvider != null) {
                Security.removeProvider(conscryptProvider.getName());
            }
        }
    }

    @Test
    public void testPickBestDigestForV4_orderingAndUnknownAlgorithm() throws Exception {
        byte[] sha256 = new byte[] {1, 2, 3};
        byte[] verity256 = new byte[] {4, 5, 6};
        byte[] sha512 = new byte[] {7, 8, 9, 10};

        ApkSigningBlockUtils.Result.SignerInfo.ContentDigest dSha256 =
                new ApkSigningBlockUtils.Result.SignerInfo.ContentDigest(
                        SignatureAlgorithm.RSA_PKCS1_V1_5_WITH_SHA256.getId(), sha256);
        ApkSigningBlockUtils.Result.SignerInfo.ContentDigest dVerity =
                new ApkSigningBlockUtils.Result.SignerInfo.ContentDigest(
                        SignatureAlgorithm.VERITY_RSA_PKCS1_V1_5_WITH_SHA256.getId(), verity256);
        ApkSigningBlockUtils.Result.SignerInfo.ContentDigest dSha512 =
                new ApkSigningBlockUtils.Result.SignerInfo.ContentDigest(
                        SignatureAlgorithm.RSA_PKCS1_V1_5_WITH_SHA512.getId(), sha512);
        ApkSigningBlockUtils.Result.SignerInfo.ContentDigest dUnknown =
                new ApkSigningBlockUtils.Result.SignerInfo.ContentDigest(0x7fff, new byte[] {99});

        // CHUNKED_SHA512 > VERITY_CHUNKED_SHA256 > CHUNKED_SHA256.
        assertArrayEquals(
                sha512,
                V4SchemeSigner.pickBestDigestForV4(Arrays.asList(dSha256, dVerity, dSha512)));
        // VERITY_CHUNKED_SHA256 > CHUNKED_SHA256.
        assertArrayEquals(
                verity256,
                V4SchemeSigner.pickBestDigestForV4(Arrays.asList(dSha256, dVerity)));
        // Unknown signature algorithm ID is ignored when a supported digest is present.
        assertArrayEquals(
                sha256,
                V4SchemeSigner.pickBestDigestForV4(Arrays.asList(dUnknown, dSha256)));
        // Only unknown digest algorithms fails with SignatureException.
        try {
            V4SchemeSigner.pickBestDigestForV4(Collections.singletonList(dUnknown));
            fail("Expected SignatureException when no supported digest is present");
        } catch (SignatureException expected) {
        }
    }

    private static V4Signature.SigningInfo signRsaSigningInfo(
            String signerResourceName,
            long apkSize,
            V4Signature.HashingInfo hashingInfo,
            byte[] apkDigest,
            byte[] entryPrefix)
            throws Exception {
        return signRsaSigningInfo(
                signerResourceName, apkSize, hashingInfo, apkDigest, new byte[0], entryPrefix);
    }

    private static V4Signature.SigningInfo signRsaSigningInfo(
            String signerResourceName,
            long apkSize,
            V4Signature.HashingInfo hashingInfo,
            byte[] apkDigest,
            byte[] additionalData,
            byte[] entryPrefix)
            throws Exception {
        PrivateKey privateKey =
                Resources.toPrivateKey(ApkSignerTest.class, signerResourceName + ".pk8");
        X509Certificate cert =
                Resources.toCertificate(ApkSignerTest.class, signerResourceName + ".x509.pem");
        byte[] pubKeyBytes = ApkSigningBlockUtils.encodePublicKey(cert.getPublicKey());
        byte[] certBytes = cert.getEncoded();
        int algId = SignatureAlgorithm.RSA_PKCS1_V1_5_WITH_SHA256.getId();
        V4Signature.SigningInfo unsignedInfo =
                new V4Signature.SigningInfo(
                        apkDigest, certBytes, additionalData, pubKeyBytes, algId, new byte[0]);
        byte[] signedData =
                (entryPrefix == null)
                        ? V4Signature.getSignedData(apkSize, hashingInfo, unsignedInfo)
                        : V4Signature.getSignedDataV42(
                                apkSize, hashingInfo, unsignedInfo, entryPrefix);
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(privateKey);
        sig.update(signedData);
        byte[] sigBytes = sig.sign();
        return new V4Signature.SigningInfo(
                apkDigest, certBytes, additionalData, pubKeyBytes, algId, sigBytes);
    }

    private static File writeTempIdsigFile(byte[] idsigBytes) throws IOException {
        File tmp = File.createTempFile("v42-test-", ".idsig");
        tmp.deleteOnExit();
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(idsigBytes);
        }
        return tmp;
    }

    private static boolean hasIssue(
            List<ApkVerifier.IssueWithParams> messages, ApkVerifier.Issue expected) {
        for (ApkVerifier.IssueWithParams msg : messages) {
            if (msg.getIssue() == expected) {
                return true;
            }
        }
        return false;
    }

    private static boolean anySignerHasError(
            ApkSigningBlockUtils.Result result, ApkVerifier.Issue expected) {
        for (ApkSigningBlockUtils.Result.SignerInfo signer : result.signers) {
            if (hasIssue(signer.getErrors(), expected)) {
                return true;
            }
        }
        for (ApkSigningBlockUtils.Result.V42EntryInfo entry : result.v42Entries) {
            for (ApkSigningBlockUtils.Result.SignerInfo signer : entry.signers) {
                if (hasIssue(signer.getErrors(), expected)) {
                    return true;
                }
            }
        }
        return false;
    }

    @Test
    public void testV4SchemeVerifier_validRegionAndUnknownEntryVersionSkipped() throws Exception {
        DataSource apk = Resources.toDataSource(ApkVerifierTest.class, "v3-only-with-stamp.apk");
        ApkSigningBlockUtils.VerityTreeAndDigest verity =
                ApkSigningBlockUtils.computeChunkVerityTreeAndDigest(
                        RunnablesExecutor.SINGLE_THREADED, apk, null);
        V4Signature.HashingInfo hashingInfo =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[0],
                        verity.rootHash);
        byte[] digest1 = new byte[32];
        Arrays.fill(digest1, (byte) 0x11);
        byte[] digest2 = new byte[64];
        Arrays.fill(digest2, (byte) 0x22);

        V4Signature.SigningInfo legacyDefault =
                signRsaSigningInfo(
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        digest1,
                        null);
        V4Signature sig =
                new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new V4Signature.SigningInfos(legacyDefault).toByteArray());

        byte[] entryPrefix =
                V4ExtensionRegion.buildV1PrefixBytes(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, 38, 0, 2);
        V4Signature.SigningInfo entrySi1 =
                signRsaSigningInfo(
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        digest1,
                        entryPrefix);
        V4Signature.SigningInfo entrySi2 =
                signRsaSigningInfo(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        digest2,
                        entryPrefix);
        EntryV1 v1Before =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        38,
                        0,
                        Arrays.asList(entrySi1, entrySi2));
        byte[] afterPrefix =
                V4ExtensionRegion.buildV1PrefixBytes(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID, 38, Integer.MAX_VALUE, 0, 1);
        V4Signature.SigningInfo afterSi =
                signRsaSigningInfo(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        digest2,
                        afterPrefix);
        EntryV1 v1After =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        38,
                        Integer.MAX_VALUE,
                        0,
                        Collections.singletonList(afterSi));
        byte[] unsupportedRaw =
                buildRawEntryBytes(
                        2,
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        39,
                        Integer.MAX_VALUE,
                        new byte[] {1, 2, 3, 4});
        byte[] regionBytes =
                buildRawRegionBytes(
                        Arrays.asList(
                                serializeEntryV1Payload(v1Before),
                                unsupportedRaw,
                                serializeEntryV1Payload(v1After)));

        // Verify both with the full verity tree and with a tree-elided (0-byte tree) .idsig.
        for (byte[] treeToWrite : new byte[][] {verity.tree, new byte[0]}) {
            File idsigFile = writeTempIdsigFile(buildIdsigBytes(sig, treeToWrite, regionBytes));
            try {
                ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, idsigFile);
                assertFalse(result.containsErrors());
                assertTrue(result.verified);
                assertFalse(result.isDefaultSignerPlaceholder);
                assertEquals(1, result.signers.size());
                assertEquals(3, result.v42Entries.size());
                assertEquals(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, result.v42Entries.get(0).blockId);
                assertEquals(2, result.v42Entries.get(0).signers.size());
                assertArrayEquals(
                        digest1,
                        result.v42Entries.get(0).signers.get(0).contentDigests.get(0).getValue());
                assertArrayEquals(
                        digest2,
                        result.v42Entries.get(0).signers.get(1).contentDigests.get(0).getValue());
                assertEquals(2, result.v42Entries.get(1).entryVersion);
                assertEquals(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, result.v42Entries.get(1).blockId);
                assertEquals(39, result.v42Entries.get(1).minSdkVersion);
                assertEquals(Integer.MAX_VALUE, result.v42Entries.get(1).maxSdkVersion);
                assertTrue(result.v42Entries.get(1).signers.isEmpty());
                assertEquals(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID, result.v42Entries.get(2).blockId);
                assertEquals(1, result.v42Entries.get(2).signers.size());
                assertArrayEquals(
                        digest2,
                        result.v42Entries.get(2).signers.get(0).contentDigests.get(0).getValue());
                assertTrue(
                        hasIssue(
                                result.getWarnings(),
                                ApkVerifier.Issue.V42_SIG_UNSUPPORTED_ENTRY_VERSION));
            } finally {
                idsigFile.delete();
            }
        }
    }

    @Test
    public void testV4SchemeVerifier_framingErrorsProduceWarningNotError() throws Exception {
        DataSource apk = Resources.toDataSource(ApkVerifierTest.class, "v3-only-with-stamp.apk");
        ApkSigningBlockUtils.VerityTreeAndDigest verity =
                ApkSigningBlockUtils.computeChunkVerityTreeAndDigest(
                        RunnablesExecutor.SINGLE_THREADED, apk, null);
        V4Signature.HashingInfo hashingInfo =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[0],
                        verity.rootHash);
        V4Signature.SigningInfo legacyDefault =
                signRsaSigningInfo(
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        new byte[32],
                        null);
        V4Signature sig =
                new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new V4Signature.SigningInfos(legacyDefault).toByteArray());
        byte[] baseIdsig = buildIdsigBytes(sig, new byte[0], null);

        // 1. ZERO_SIZE
        ByteBuffer zeroBuf =
                ByteBuffer.allocate(baseIdsig.length + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        zeroBuf.put(baseIdsig).putInt(0).putLong(EXTENSION_REGION_MAGIC);

        // 2. TOO_LARGE
        ByteBuffer tooLargeBuf =
                ByteBuffer.allocate(baseIdsig.length + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        tooLargeBuf
                .put(baseIdsig)
                .putInt(MAX_EXTENSION_REGION_SIZE + 1)
                .putLong(EXTENSION_REGION_MAGIC);

        // 3. NOT_ADJACENT
        byte[] validRegion =
                buildRawRegionBytes(
                        Collections.singletonList(
                                buildRawEntryBytes(
                                        2,
                                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                                        37,
                                        Integer.MAX_VALUE,
                                        new byte[4])));
        ByteBuffer gapBuf =
                ByteBuffer.allocate(baseIdsig.length + 1 + validRegion.length)
                        .order(ByteOrder.LITTLE_ENDIAN);
        gapBuf.put(baseIdsig).put((byte) 0xFF).put(validRegion);

        // 4. ENTRY_OVERRUN
        ByteBuffer overrunBuf =
                ByteBuffer.allocate(baseIdsig.length + 4 + 20 + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        overrunBuf
                .put(baseIdsig)
                .putInt(21)
                .put(new byte[20])
                .putInt(24)
                .putLong(EXTENSION_REGION_MAGIC);

        // 5. ENTRY_TOO_SHORT
        ByteBuffer shortEntryBuf =
                ByteBuffer.allocate(baseIdsig.length + 4 + 19 + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        shortEntryBuf
                .put(baseIdsig)
                .putInt(19)
                .put(new byte[19])
                .putInt(23)
                .putLong(EXTENSION_REGION_MAGIC);

        // 6. TOO_MANY_ENTRIES (65 entries)
        int singleUnknownEntrySize = 4 + ENTRY_SELECTION_PREFIX_SIZE;
        long entriesSize65 = 65L * singleUnknownEntrySize;
        ByteBuffer tooManyBuf =
                ByteBuffer.allocate(
                                baseIdsig.length + (int) entriesSize65 + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        tooManyBuf.put(baseIdsig);
        for (int i = 0; i < 65; i++) {
            tooManyBuf
                    .putInt(ENTRY_SELECTION_PREFIX_SIZE)
                    .putInt(2)
                    .putInt(APK_SIGNATURE_SCHEME_V32_BLOCK_ID)
                    .putInt(37 + i)
                    .putInt(37 + i)
                    .putInt(0);
        }
        tooManyBuf.putInt((int) entriesSize65).putLong(EXTENSION_REGION_MAGIC);

        byte[][] malformedPayloads =
                new byte[][] {
                    zeroBuf.array(),
                    tooLargeBuf.array(),
                    gapBuf.array(),
                    overrunBuf.array(),
                    shortEntryBuf.array(),
                    tooManyBuf.array()
                };
        AbsentReason[] expectedReasons =
                new AbsentReason[] {
                    AbsentReason.ZERO_SIZE,
                    AbsentReason.TOO_LARGE,
                    AbsentReason.NOT_ADJACENT,
                    AbsentReason.ENTRY_OVERRUN,
                    AbsentReason.ENTRY_TOO_SHORT,
                    AbsentReason.TOO_MANY_ENTRIES
                };

        for (int i = 0; i < malformedPayloads.length; i++) {
            File idsigFile = writeTempIdsigFile(malformedPayloads[i]);
            try {
                ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, idsigFile);
                assertFalse("Case " + expectedReasons[i], result.containsErrors());
                assertTrue("Case " + expectedReasons[i], result.verified);
                assertTrue("Case " + expectedReasons[i], result.v42Entries.isEmpty());
                assertTrue(
                        "Case " + expectedReasons[i],
                        hasIssue(
                                result.getWarnings(),
                                ApkVerifier.Issue.V42_SIG_MALFORMED_EXTENSION_REGION));
                assertEquals(
                        expectedReasons[i], result.getWarnings().get(0).getParams()[0]);
            } finally {
                idsigFile.delete();
            }
        }
    }

    @Test
    public void testV4SchemeVerifier_corruptedSignatureHeaderTamperingAndLegacyReplayFail()
            throws Exception {
        DataSource apk = Resources.toDataSource(ApkVerifierTest.class, "v3-only-with-stamp.apk");
        ApkSigningBlockUtils.VerityTreeAndDigest verity =
                ApkSigningBlockUtils.computeChunkVerityTreeAndDigest(
                        RunnablesExecutor.SINGLE_THREADED, apk, null);
        V4Signature.HashingInfo hashingInfo =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[0],
                        verity.rootHash);
        byte[] digest = new byte[32];
        V4Signature.SigningInfo legacyDefault =
                signRsaSigningInfo(
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        digest,
                        null);
        V4Signature sig =
                new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new V4Signature.SigningInfos(legacyDefault).toByteArray());

        byte[] origPrefix =
                V4ExtensionRegion.buildV1PrefixBytes(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, 40, 0, 1);
        V4Signature.SigningInfo validEntrySi =
                signRsaSigningInfo(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        digest,
                        origPrefix);

        // 1. Corrupted entry signature.
        byte[] corruptedSigBytes = validEntrySi.signature.clone();
        corruptedSigBytes[0] ^= 0x01;
        V4Signature.SigningInfo corruptedSi =
                new V4Signature.SigningInfo(
                        validEntrySi.apkDigest,
                        validEntrySi.certificate,
                        validEntrySi.additionalData,
                        validEntrySi.publicKey,
                        validEntrySi.signatureAlgorithmId,
                        corruptedSigBytes);
        EntryV1 corruptedEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        40,
                        0,
                        Collections.singletonList(corruptedSi));

        // 2. Tampered block_id after signing.
        EntryV1 tamperedBlockIdEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        37,
                        40,
                        0,
                        Collections.singletonList(validEntrySi));

        // 3. Tampered min_sdk_version after signing.
        EntryV1 tamperedMinSdkEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        38,
                        40,
                        0,
                        Collections.singletonList(validEntrySi));

        // 4. Tampered max_sdk_version after signing.
        EntryV1 tamperedMaxSdkEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        41,
                        0,
                        Collections.singletonList(validEntrySi));

        // 5. Tampered signer_count after signing (signed with signer_count=2, serialized with 1).
        byte[] wrongCountPrefix =
                V4ExtensionRegion.buildV1PrefixBytes(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, 40, 0, 2);
        V4Signature.SigningInfo wrongCountSi =
                signRsaSigningInfo(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        digest,
                        wrongCountPrefix);
        EntryV1 tamperedSignerCountEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        40,
                        0,
                        Collections.singletonList(wrongCountSi));

        // 6. Tampered entry_version after signing (signed with entry_version=2, serialized with 1).
        byte[] wrongVersionPrefix = origPrefix.clone();
        ByteBuffer.wrap(wrongVersionPrefix, 0, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(2);
        V4Signature.SigningInfo wrongVersionSi =
                signRsaSigningInfo(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        digest,
                        wrongVersionPrefix);
        EntryV1 tamperedEntryVersionEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        40,
                        0,
                        Collections.singletonList(wrongVersionSi));

        // 7. Legacy signature pasted directly into an extension entry.
        EntryV1 replayedLegacyEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        40,
                        0,
                        Collections.singletonList(legacyDefault));

        // 7a. Tampered flags after signing (known bit 0 or unknown bit 1 flipped).
        EntryV1 tamperedDevFlagEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        40,
                        ENTRY_FLAG_TARGETS_DEV_RELEASE,
                        Collections.singletonList(validEntrySi));
        EntryV1 tamperedUnknownFlagEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        40,
                        0x2,
                        Collections.singletonList(validEntrySi));

        EntryV1[] invalidEntries =
                new EntryV1[] {
                    corruptedEntry,
                    tamperedBlockIdEntry,
                    tamperedMinSdkEntry,
                    tamperedMaxSdkEntry,
                    tamperedSignerCountEntry,
                    tamperedEntryVersionEntry,
                    replayedLegacyEntry,
                    tamperedDevFlagEntry,
                    tamperedUnknownFlagEntry
                };

        for (int i = 0; i < invalidEntries.length; i++) {
            byte[] region =
                    V4ExtensionRegion.serialize(Collections.singletonList(invalidEntries[i]));
            File idsigFile = writeTempIdsigFile(buildIdsigBytes(sig, new byte[0], region));
            try {
                ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, idsigFile);
                assertTrue("Case " + i + " must contain errors", result.containsErrors());
                assertFalse("Case " + i + " must not be verified", result.verified);
                assertTrue(
                        "Case " + i + " must fail signature verification",
                        anySignerHasError(result, ApkVerifier.Issue.V4_SIG_DID_NOT_VERIFY)
                                || anySignerHasError(
                                        result, ApkVerifier.Issue.V4_SIG_VERIFY_EXCEPTION));
            } finally {
                idsigFile.delete();
            }
        }

        // 7b. Relabeling a validly signed v1 entry's entry_version on the wire to an unsupported
        // version (2) turns it into a skipped UnsupportedEntry with a warning and no verified
        // signers.
        EntryV1 validV1Entry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        40,
                        0,
                        Collections.singletonList(validEntrySi));
        byte[] relabeledRegion =
                V4ExtensionRegion.serialize(Collections.singletonList(validV1Entry));
        // Offset 4 is the start of entry #1's entry_version field inside the serialized region.
        ByteBuffer.wrap(relabeledRegion, 4, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(2);
        File relabeledFile = writeTempIdsigFile(buildIdsigBytes(sig, new byte[0], relabeledRegion));
        try {
            ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, relabeledFile);
            assertFalse(result.containsErrors());
            assertTrue(result.verified);
            assertEquals(1, result.v42Entries.size());
            assertEquals(2, result.v42Entries.get(0).entryVersion);
            assertTrue(result.v42Entries.get(0).signers.isEmpty());
            assertTrue(
                    hasIssue(
                            result.getWarnings(),
                            ApkVerifier.Issue.V42_SIG_UNSUPPORTED_ENTRY_VERSION));
        } finally {
            relabeledFile.delete();
        }

        // 8. Extension entry signer whose certificate public key and SigningInfo.publicKey mismatch
        // fails with V4_SIG_PUBLIC_KEY_MISMATCH_BETWEEN_CERTIFICATE_AND_SIGNATURES_RECORD.
        PrivateKey firstKey =
                Resources.toPrivateKey(
                        ApkSignerTest.class, FIRST_RSA_2048_SIGNER_RESOURCE_NAME + ".pk8");
        X509Certificate firstCert =
                Resources.toCertificate(
                        ApkSignerTest.class, FIRST_RSA_2048_SIGNER_RESOURCE_NAME + ".x509.pem");
        X509Certificate secondCert =
                Resources.toCertificate(
                        ApkSignerTest.class, SECOND_RSA_2048_SIGNER_RESOURCE_NAME + ".x509.pem");
        byte[] firstPubKeyBytes = ApkSigningBlockUtils.encodePublicKey(firstCert.getPublicKey());
        byte[] secondCertBytes = secondCert.getEncoded();
        int rsaSha256AlgId = SignatureAlgorithm.RSA_PKCS1_V1_5_WITH_SHA256.getId();
        V4Signature.SigningInfo mismatchUnsigned =
                new V4Signature.SigningInfo(
                        digest,
                        secondCertBytes,
                        new byte[0],
                        firstPubKeyBytes,
                        rsaSha256AlgId,
                        new byte[0]);
        byte[] mismatchSignedData =
                V4Signature.getSignedDataV42(apk.size(), hashingInfo, mismatchUnsigned, origPrefix);
        Signature rsaSig = Signature.getInstance("SHA256withRSA");
        rsaSig.initSign(firstKey);
        rsaSig.update(mismatchSignedData);
        V4Signature.SigningInfo mismatchPubKeySi =
                new V4Signature.SigningInfo(
                        digest,
                        secondCertBytes,
                        new byte[0],
                        firstPubKeyBytes,
                        rsaSha256AlgId,
                        rsaSig.sign());
        EntryV1 mismatchPubKeyEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        40,
                        0,
                        Collections.singletonList(mismatchPubKeySi));
        File mismatchPubKeyFile =
                writeTempIdsigFile(
                        buildIdsigBytes(
                                sig,
                                new byte[0],
                                V4ExtensionRegion.serialize(
                                        Collections.singletonList(mismatchPubKeyEntry))));
        try {
            ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, mismatchPubKeyFile);
            assertTrue(result.containsErrors());
            assertFalse(result.verified);
            assertTrue(
                    anySignerHasError(
                            result,
                            ApkVerifier.Issue
                                    .V4_SIG_PUBLIC_KEY_MISMATCH_BETWEEN_CERTIFICATE_AND_SIGNATURES_RECORD));
        } finally {
            mismatchPubKeyFile.delete();
        }
    }

    @Test
    public void testV4SchemeVerifier_nonEmptyAdditionalDataVerifiedAndTamperFails()
            throws Exception {
        DataSource apk = Resources.toDataSource(ApkVerifierTest.class, "v3-only-with-stamp.apk");
        ApkSigningBlockUtils.VerityTreeAndDigest verity =
                ApkSigningBlockUtils.computeChunkVerityTreeAndDigest(
                        RunnablesExecutor.SINGLE_THREADED, apk, null);
        V4Signature.HashingInfo hashingInfo =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[0],
                        verity.rootHash);
        byte[] digest = new byte[32];
        V4Signature.SigningInfo legacyDefault =
                signRsaSigningInfo(
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        digest,
                        null);
        V4Signature sig =
                new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new V4Signature.SigningInfos(legacyDefault).toByteArray());

        byte[] entryPrefix =
                V4ExtensionRegion.buildV1PrefixBytes(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 38, Integer.MAX_VALUE, 0, 1);
        byte[] additionalData = new byte[] {0x0a, 0x0b, 0x0c, 0x0d};
        V4Signature.SigningInfo signedWithAdditionalData =
                signRsaSigningInfo(
                        SECOND_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        digest,
                        additionalData,
                        entryPrefix);
        EntryV1 validEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        38,
                        Integer.MAX_VALUE,
                        0,
                        Collections.singletonList(signedWithAdditionalData));
        File validIdsigFile =
                writeTempIdsigFile(
                        buildIdsigBytes(
                                sig,
                                new byte[0],
                                V4ExtensionRegion.serialize(
                                        Collections.singletonList(validEntry))));
        try {
            ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, validIdsigFile);
            assertFalse(result.containsErrors());
            assertTrue(result.verified);
            assertEquals(1, result.v42Entries.size());
            assertEquals(1, result.v42Entries.get(0).signers.size());
        } finally {
            validIdsigFile.delete();
        }

        // Mutating additionalData after signing must fail signature verification.
        byte[] tamperedAdditionalData = additionalData.clone();
        tamperedAdditionalData[0] ^= 0x01;
        V4Signature.SigningInfo tamperedSi =
                new V4Signature.SigningInfo(
                        signedWithAdditionalData.apkDigest,
                        signedWithAdditionalData.certificate,
                        tamperedAdditionalData,
                        signedWithAdditionalData.publicKey,
                        signedWithAdditionalData.signatureAlgorithmId,
                        signedWithAdditionalData.signature);
        EntryV1 tamperedEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        38,
                        Integer.MAX_VALUE,
                        0,
                        Collections.singletonList(tamperedSi));
        File tamperedIdsigFile =
                writeTempIdsigFile(
                        buildIdsigBytes(
                                sig,
                                new byte[0],
                                V4ExtensionRegion.serialize(
                                        Collections.singletonList(tamperedEntry))));
        try {
            ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, tamperedIdsigFile);
            assertTrue(result.containsErrors());
            assertFalse(result.verified);
            assertTrue(anySignerHasError(result, ApkVerifier.Issue.V4_SIG_DID_NOT_VERIFY));
        } finally {
            tamperedIdsigFile.delete();
        }
    }

    @Test
    public void testV4SchemeVerifier_leftoverBytesInEntryOrSigningInfoFail() throws Exception {
        DataSource apk = Resources.toDataSource(ApkVerifierTest.class, "v3-only-with-stamp.apk");
        ApkSigningBlockUtils.VerityTreeAndDigest verity =
                ApkSigningBlockUtils.computeChunkVerityTreeAndDigest(
                        RunnablesExecutor.SINGLE_THREADED, apk, null);
        V4Signature.HashingInfo hashingInfo =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[0],
                        verity.rootHash);
        V4Signature.SigningInfo legacyDefault =
                signRsaSigningInfo(
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        new byte[32],
                        null);
        V4Signature sig =
                new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new V4Signature.SigningInfos(legacyDefault).toByteArray());
        byte[] baseIdsig = buildIdsigBytes(sig, new byte[0], null);
        byte[] siBytes = legacyDefault.toByteArray();

        // 1. Leftover byte inside a SigningInfo slice.
        byte[] siWithTrailing = Arrays.copyOf(siBytes, siBytes.length + 1);
        int entryLen1 = ENTRY_V1_PREFIX_SIZE + 4 + siWithTrailing.length;
        ByteBuffer buf1 =
                ByteBuffer.allocate(baseIdsig.length + 4 + entryLen1 + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        buf1.put(baseIdsig)
                .putInt(entryLen1)
                .put(
                        V4ExtensionRegion.buildV1PrefixBytes(
                                APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, Integer.MAX_VALUE, 0, 1));
        V4Signature.writeBytes(buf1, siWithTrailing);
        buf1.putInt(4 + entryLen1).putLong(EXTENSION_REGION_MAGIC);

        // 2. Leftover byte inside an Entry after signing_info[].
        int entryLen2 = ENTRY_V1_PREFIX_SIZE + 4 + siBytes.length + 1;
        ByteBuffer buf2 =
                ByteBuffer.allocate(baseIdsig.length + 4 + entryLen2 + EXTENSION_TRAILER_SIZE)
                        .order(ByteOrder.LITTLE_ENDIAN);
        buf2.put(baseIdsig)
                .putInt(entryLen2)
                .put(
                        V4ExtensionRegion.buildV1PrefixBytes(
                                APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, Integer.MAX_VALUE, 0, 1));
        V4Signature.writeBytes(buf2, siBytes);
        buf2.put((byte) 0x00).putInt(4 + entryLen2).putLong(EXTENSION_REGION_MAGIC);

        for (byte[] badIdsig : new byte[][] {buf1.array(), buf2.array()}) {
            File idsigFile = writeTempIdsigFile(badIdsig);
            try {
                ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, idsigFile);
                assertTrue(result.containsErrors());
                assertFalse(result.verified);
                assertTrue(
                        hasIssue(result.getErrors(), ApkVerifier.Issue.V42_SIG_MALFORMED_ENTRY));
            } finally {
                idsigFile.delete();
            }
        }
    }

    @Test
    public void testV4SchemeVerifier_placeholderDefaultSignerAndWrongBlockId() throws Exception {
        DataSource apk = Resources.toDataSource(ApkVerifierTest.class, "v3-only-with-stamp.apk");
        ApkSigningBlockUtils.VerityTreeAndDigest verity =
                ApkSigningBlockUtils.computeChunkVerityTreeAndDigest(
                        RunnablesExecutor.SINGLE_THREADED, apk, null);
        V4Signature.HashingInfo hashingInfo =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[0],
                        verity.rootHash);
        byte[] digest = new byte[32];

        // 1. Valid placeholder default signer + valid V4.2 entry.
        V4Signature placeholderSig =
                new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new V4Signature.SigningInfos(V4Signature.SigningInfo.placeholder())
                                .toByteArray());
        byte[] entryPrefix =
                V4ExtensionRegion.buildV1PrefixBytes(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, Integer.MAX_VALUE, 0, 1);
        V4Signature.SigningInfo entrySi =
                signRsaSigningInfo(
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        digest,
                        entryPrefix);
        EntryV1 entry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        0,
                        Collections.singletonList(entrySi));
        byte[] region = V4ExtensionRegion.serialize(Collections.singletonList(entry));
        File validPlaceholderFile =
                writeTempIdsigFile(buildIdsigBytes(placeholderSig, new byte[0], region));
        try {
            ApkSigningBlockUtils.Result result =
                    V4SchemeVerifier.verify(apk, validPlaceholderFile);
            assertFalse(result.containsErrors());
            assertTrue(result.verified);
            assertTrue(result.isDefaultSignerPlaceholder);
            assertTrue(result.signers.isEmpty());
            assertEquals(1, result.v42Entries.size());
            assertFalse(
                    result.v42Entries
                            .get(0)
                            .signers
                            .get(0)
                            .verifiedContentDigests
                            .isEmpty());
        } finally {
            validPlaceholderFile.delete();
        }

        // 2. Malformed placeholder (signatureAlgorithmId == 0 with non-empty byte field).
        V4Signature.SigningInfo malformedPlaceholder =
                new V4Signature.SigningInfo(
                        new byte[] {1},
                        new byte[0],
                        new byte[0],
                        new byte[0],
                        V4ExtensionRegion.PLACEHOLDER_SIGNATURE_ALGORITHM_ID,
                        new byte[0]);
        V4Signature malformedPlaceholderSig =
                new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new V4Signature.SigningInfos(malformedPlaceholder).toByteArray());
        File badPlaceholderFile =
                writeTempIdsigFile(buildIdsigBytes(malformedPlaceholderSig, new byte[0], region));
        try {
            ApkSigningBlockUtils.Result result =
                    V4SchemeVerifier.verify(apk, badPlaceholderFile);
            assertTrue(result.containsErrors());
            assertFalse(result.verified);
            assertTrue(hasIssue(result.getErrors(), ApkVerifier.Issue.V4_SIG_MALFORMED_SIGNERS));
            assertEquals(1, result.getErrors().get(0).getParams()[0]);
        } finally {
            badPlaceholderFile.delete();
        }

        // 2b. Placeholder default signer with no V4.1 block and no V4.2 entry is rejected.
        File standalonePlaceholderFile =
                writeTempIdsigFile(buildIdsigBytes(placeholderSig, new byte[0], null));
        try {
            ApkSigningBlockUtils.Result result =
                    V4SchemeVerifier.verify(apk, standalonePlaceholderFile);
            assertTrue(result.containsErrors());
            assertFalse(result.verified);
            assertTrue(
                    hasIssue(
                            result.getErrors(),
                            ApkVerifier.Issue.V4_SIG_PLACEHOLDER_REQUIRES_SIGNER));
        } finally {
            standalonePlaceholderFile.delete();
        }

        // 3. V4.1 SigningInfoBlock with wrong blockId is rejected.
        V4Signature.SigningInfo legacyDefault =
                signRsaSigningInfo(
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        hashingInfo,
                        digest,
                        null);
        V4Signature.SigningInfoBlock wrongBlock =
                new V4Signature.SigningInfoBlock(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID, legacyDefault.toByteArray());
        V4Signature wrongBlockSig =
                new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new V4Signature.SigningInfos(legacyDefault, wrongBlock).toByteArray());
        File wrongBlockFile =
                writeTempIdsigFile(buildIdsigBytes(wrongBlockSig, new byte[0], null));
        try {
            ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, wrongBlockFile);
            assertTrue(result.containsErrors());
            assertFalse(result.verified);
            assertTrue(
                    hasIssue(result.getErrors(), ApkVerifier.Issue.V41_SIG_UNKNOWN_BLOCK_ID));
        } finally {
            wrongBlockFile.delete();
        }

        // 4. Placeholder-shaped SigningInfo (algorithm 0) inside a V4.2 entry or V4.1 block is
        // rejected with V4_SIG_UNKNOWN_SIG_ALGORITHM.
        EntryV1 placeholderInEntry =
                new EntryV1(
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        37,
                        Integer.MAX_VALUE,
                        0,
                        Collections.singletonList(V4Signature.SigningInfo.placeholder()));
        File placeholderInEntryFile =
                writeTempIdsigFile(
                        buildIdsigBytes(
                                new V4Signature(
                                        V4Signature.CURRENT_VERSION,
                                        hashingInfo.toByteArray(),
                                        new V4Signature.SigningInfos(legacyDefault).toByteArray()),
                                new byte[0],
                                V4ExtensionRegion.serialize(
                                        Collections.singletonList(placeholderInEntry))));
        try {
            ApkSigningBlockUtils.Result result =
                    V4SchemeVerifier.verify(apk, placeholderInEntryFile);
            assertTrue(result.containsErrors());
            assertFalse(result.verified);
            assertTrue(anySignerHasError(result, ApkVerifier.Issue.V4_SIG_UNKNOWN_SIG_ALGORITHM));
        } finally {
            placeholderInEntryFile.delete();
        }

        V4Signature.SigningInfoBlock placeholderV41Block =
                new V4Signature.SigningInfoBlock(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                        V4Signature.SigningInfo.placeholder().toByteArray());
        File placeholderInV41File =
                writeTempIdsigFile(
                        buildIdsigBytes(
                                new V4Signature(
                                        V4Signature.CURRENT_VERSION,
                                        hashingInfo.toByteArray(),
                                        new V4Signature.SigningInfos(
                                                        legacyDefault, placeholderV41Block)
                                                .toByteArray()),
                                new byte[0],
                                null));
        try {
            ApkSigningBlockUtils.Result result =
                    V4SchemeVerifier.verify(apk, placeholderInV41File);
            assertTrue(result.containsErrors());
            assertFalse(result.verified);
            assertTrue(anySignerHasError(result, ApkVerifier.Issue.V4_SIG_UNKNOWN_SIG_ALGORITHM));
        } finally {
            placeholderInV41File.delete();
        }

        // 5. Placeholder default signer + only unsupported-entry_version entries is rejected with
        // V4_SIG_PLACEHOLDER_REQUIRES_SIGNER and warns with V42_SIG_UNSUPPORTED_ENTRY_VERSION.
        byte[] onlyUnsupportedRegion =
                buildRawRegionBytes(
                        Collections.singletonList(
                                buildRawEntryBytes(
                                        2,
                                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                                        37,
                                        Integer.MAX_VALUE,
                                        new byte[] {1, 2, 3, 4})));
        File placeholderUnknownOnlyFile =
                writeTempIdsigFile(
                        buildIdsigBytes(placeholderSig, new byte[0], onlyUnsupportedRegion));
        try {
            ApkSigningBlockUtils.Result result =
                    V4SchemeVerifier.verify(apk, placeholderUnknownOnlyFile);
            assertTrue(result.containsErrors());
            assertFalse(result.verified);
            assertTrue(
                    hasIssue(
                            result.getErrors(),
                            ApkVerifier.Issue.V4_SIG_PLACEHOLDER_REQUIRES_SIGNER));
            assertTrue(
                    hasIssue(
                            result.getWarnings(),
                            ApkVerifier.Issue.V42_SIG_UNSUPPORTED_ENTRY_VERSION));
        } finally {
            placeholderUnknownOnlyFile.delete();
        }

        // 6. Placeholder default signer + wrong rawRootHash reports V4_SIG_APK_ROOT_DID_NOT_VERIFY
        // on result.
        byte[] wrongRootHash = verity.rootHash.clone();
        wrongRootHash[0] ^= 0x01;
        V4Signature.HashingInfo wrongHashingInfo =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[0],
                        wrongRootHash);
        V4Signature.SigningInfo wrongRootEntrySi =
                signRsaSigningInfo(
                        FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                        apk.size(),
                        wrongHashingInfo,
                        digest,
                        entryPrefix);
        File wrongRootPlaceholderFile =
                writeTempIdsigFile(
                        buildIdsigBytes(
                                new V4Signature(
                                        V4Signature.CURRENT_VERSION,
                                        wrongHashingInfo.toByteArray(),
                                        new V4Signature.SigningInfos(
                                                        V4Signature.SigningInfo.placeholder())
                                                .toByteArray()),
                                new byte[0],
                                V4ExtensionRegion.serialize(
                                        Collections.singletonList(
                                                new EntryV1(
                                                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                                                        37,
                                                        Integer.MAX_VALUE,
                                                        0,
                                                        Collections.singletonList(
                                                                wrongRootEntrySi))))));
        try {
            ApkSigningBlockUtils.Result result =
                    V4SchemeVerifier.verify(apk, wrongRootPlaceholderFile);
            assertTrue(result.containsErrors());
            assertFalse(result.verified);
            assertTrue(
                    hasIssue(result.getErrors(), ApkVerifier.Issue.V4_SIG_APK_ROOT_DID_NOT_VERIFY));
        } finally {
            wrongRootPlaceholderFile.delete();
        }

        // 7. Placeholder default signer + valid V4.1 SigningInfoBlock is accepted.
        V4Signature.SigningInfoBlock validV41Block =
                new V4Signature.SigningInfoBlock(
                        APK_SIGNATURE_SCHEME_V31_BLOCK_ID, legacyDefault.toByteArray());
        File placeholderPlusV41File =
                writeTempIdsigFile(
                        buildIdsigBytes(
                                new V4Signature(
                                        V4Signature.CURRENT_VERSION,
                                        hashingInfo.toByteArray(),
                                        new V4Signature.SigningInfos(
                                                        V4Signature.SigningInfo.placeholder(),
                                                        validV41Block)
                                                .toByteArray()),
                                new byte[0],
                                null));
        try {
            ApkSigningBlockUtils.Result result =
                    V4SchemeVerifier.verify(apk, placeholderPlusV41File);
            assertFalse(result.containsErrors());
            assertTrue(result.verified);
            assertTrue(result.isDefaultSignerPlaceholder);
            assertEquals(1, result.signers.size());
            assertEquals(0, result.signers.get(0).index);
        } finally {
            placeholderPlusV41File.delete();
        }

        // Default signer + V4.1 SigningInfoBlock must receive distinct positions (0 and 1).
        File defaultPlusV41File =
                writeTempIdsigFile(
                        buildIdsigBytes(
                                new V4Signature(
                                        V4Signature.CURRENT_VERSION,
                                        hashingInfo.toByteArray(),
                                        new V4Signature.SigningInfos(legacyDefault, validV41Block)
                                                .toByteArray()),
                                new byte[0],
                                null));
        try {
            ApkSigningBlockUtils.Result result =
                    V4SchemeVerifier.verify(apk, defaultPlusV41File);
            assertFalse(result.containsErrors());
            assertTrue(result.verified);
            assertEquals(2, result.signers.size());
            assertEquals(0, result.signers.get(0).index);
            assertEquals(1, result.signers.get(1).index);
        } finally {
            defaultPlusV41File.delete();
        }

        // 8. Legacy V4.0 with 0-length verity_tree verifies, while wrong non-empty tree fails with
        // V4_SIG_APK_TREE_DID_NOT_VERIFY.
        V4Signature legacyOnlySig =
                new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new V4Signature.SigningInfos(legacyDefault).toByteArray());
        File legacyZeroTreeFile =
                writeTempIdsigFile(buildIdsigBytes(legacyOnlySig, new byte[0], null));
        try {
            ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, legacyZeroTreeFile);
            assertFalse(result.containsErrors());
            assertTrue(result.verified);
        } finally {
            legacyZeroTreeFile.delete();
        }

        byte[] wrongTree = verity.tree.clone();
        wrongTree[0] ^= 0x01;
        File legacyWrongTreeFile =
                writeTempIdsigFile(buildIdsigBytes(legacyOnlySig, wrongTree, null));
        try {
            ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, legacyWrongTreeFile);
            assertTrue(result.containsErrors());
            assertFalse(result.verified);
            assertTrue(
                    anySignerHasError(result, ApkVerifier.Issue.V4_SIG_APK_TREE_DID_NOT_VERIFY));
        } finally {
            legacyWrongTreeFile.delete();
        }

        // 9. 1-3 trailing bytes after signing_infos or a truncated verity_tree reports
        // V4_SIG_APK_TREE_DID_NOT_VERIFY on result instead of throwing EOFException.
        ByteArrayOutputStream legacyHeaderOnly = new ByteArrayOutputStream();
        legacyOnlySig.writeTo(legacyHeaderOnly);
        byte[] headerBytes = legacyHeaderOnly.toByteArray();
        byte[] twoTrailingBytes = Arrays.copyOf(headerBytes, headerBytes.length + 2);
        ByteBuffer truncatedTreeBuf =
                ByteBuffer.allocate(headerBytes.length + 4 + 10).order(ByteOrder.LITTLE_ENDIAN);
        truncatedTreeBuf.put(headerBytes).putInt(4096).put(new byte[10]);
        for (byte[] truncatedIdsig :
                new byte[][] {twoTrailingBytes, truncatedTreeBuf.array()}) {
            File truncatedFile = writeTempIdsigFile(truncatedIdsig);
            try {
                ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, truncatedFile);
                assertTrue(result.containsErrors());
                assertFalse(result.verified);
                assertTrue(
                        hasIssue(
                                result.getErrors(),
                                ApkVerifier.Issue.V4_SIG_APK_TREE_DID_NOT_VERIFY));
            } finally {
                truncatedFile.delete();
            }
        }

        // 10. ApkVerifier-level checks:
        // (a) Placeholder default + V4.2 entry against an APK with a V3.0 signer fails closed at
        // ApkVerifier level (never passes with unverified signer/digest binding), and a
        // placeholder-only .idsig with no V4.2 entries reports V4_SIG_PLACEHOLDER_REQUIRES_SIGNER.
        File apkLevelPlaceholderFile =
                writeTempIdsigFile(buildIdsigBytes(placeholderSig, new byte[0], region));
        File apkLevelPlaceholderNoExtFile =
                writeTempIdsigFile(buildIdsigBytes(placeholderSig, new byte[0], new byte[0]));
        try {
            ApkVerifier.Result apkResult =
                    new ApkVerifier.Builder(apk)
                            .setV4SignatureFile(apkLevelPlaceholderFile)
                            .build()
                            .verify();
            assertFalse(apkResult.isVerified());
            assertTrue(apkResult.containsErrors());
            assertTrue(
                    hasIssue(
                            apkResult.getErrors(),
                            ApkVerifier.Issue.V42_SIG_PLACEHOLDER_DEFAULT_SIGNER_USED));

            ApkVerifier.Result noExtApkResult =
                    new ApkVerifier.Builder(apk)
                            .setV4SignatureFile(apkLevelPlaceholderNoExtFile)
                            .build()
                            .verify();
            assertFalse(noExtApkResult.isVerified());
            assertTrue(noExtApkResult.containsErrors());
            assertTrue(
                    hasIssue(
                            noExtApkResult.getErrors(),
                            ApkVerifier.Issue.V4_SIG_PLACEHOLDER_REQUIRES_SIGNER));
        } finally {
            apkLevelPlaceholderFile.delete();
            apkLevelPlaceholderNoExtFile.delete();
        }

        // (b) V42_SIG_UNSUPPORTED_ENTRY_VERSION warnings propagate to ApkVerifier.Result and a
        // classically signed APK still verifies.
        DataSource origApk = Resources.toDataSource(ApkVerifierTest.class, "original.apk");
        ApkSigningBlockUtils.SignerConfig origRsaCfg = new ApkSigningBlockUtils.SignerConfig();
        PrivateKey origKey =
                Resources.toPrivateKey(
                        ApkVerifierTest.class, FIRST_RSA_2048_SIGNER_RESOURCE_NAME + ".pk8");
        X509Certificate origCert =
                Resources.toCertificate(
                        ApkVerifierTest.class, FIRST_RSA_2048_SIGNER_RESOURCE_NAME + ".x509.pem");
        origRsaCfg.keyConfig = new com.android.apksig.KeyConfig.Jca(origKey);
        origRsaCfg.certificates = Collections.singletonList(origCert);
        origRsaCfg.signatureAlgorithms =
                Collections.singletonList(SignatureAlgorithm.RSA_PKCS1_V1_5_WITH_SHA256);
        File baseOrigIdsigFile = File.createTempFile("v4ext-orig-base-", ".idsig");
        File unknownEntryApkLevelFile = null;
        try {
            V4SchemeSigner.generateV4Signature(
                    RunnablesExecutor.SINGLE_THREADED,
                    origApk,
                    new V4SchemeSigner.SignerConfig(
                            Collections.singletonList(origRsaCfg),
                            Collections.emptyList(),
                            Collections.emptyList()),
                    baseOrigIdsigFile,
                    null);
            V4Signature matchingSig;
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(baseOrigIdsigFile, "r")) {
                matchingSig = V4Signature.readFrom(DataSources.asDataSource(raf)).getFirst();
            }
            unknownEntryApkLevelFile =
                    writeTempIdsigFile(
                            buildIdsigBytes(
                                    matchingSig,
                                    new byte[0],
                                    onlyUnsupportedRegion));
            ApkVerifier.Result apkResult =
                    new ApkVerifier.Builder(origApk)
                            .setV4SignatureFile(unknownEntryApkLevelFile)
                            .build()
                            .verify();
            assertTrue(apkResult.isVerified());
            assertTrue(
                    hasIssue(
                            apkResult.getWarnings(),
                            ApkVerifier.Issue.V42_SIG_UNSUPPORTED_ENTRY_VERSION));
        } finally {
            baseOrigIdsigFile.delete();
            if (unknownEntryApkLevelFile != null) {
                unknownEntryApkLevelFile.delete();
            }
        }
    }

    @Test
    public void testV4SchemeVerifier_pqcRejectedInLegacySlotsAndAcceptedInV42Entry()
            throws Exception {
        Provider addedProvider = ApkSigTestUtils.installMlDsaProviderIfNeeded();
        try {
            assumeTrue("ML-DSA not available", ApkSigTestUtils.isMlDsaSupported());
            DataSource apk =
                    Resources.toDataSource(
                            ApkVerifierTest.class, "v3-only-with-rsa-pkcs1-sha256-2048.apk");
            ApkSigningBlockUtils.VerityTreeAndDigest verity =
                    ApkSigningBlockUtils.computeChunkVerityTreeAndDigest(
                            RunnablesExecutor.SINGLE_THREADED, apk, null);
            V4Signature.HashingInfo hashingInfo =
                    new V4Signature.HashingInfo(
                            V4Signature.HASHING_ALGORITHM_SHA256,
                            V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                            new byte[0],
                            verity.rootHash);
            byte[] digest = new byte[32];
            Arrays.fill(digest, (byte) 0x22);

            V4Signature.SigningInfo classicalDefault =
                    signRsaSigningInfo(
                            FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                            apk.size(),
                            hashingInfo,
                            digest,
                            null);
            // Use a compact SigningInfo carrying SignatureAlgorithm.ML_DSA so the legacy
            // signing_infos section stays under V4Signature's 8 KB wire limit and reaches
            // V4SchemeVerifier's allowPqc=false check.
            V4Signature.SigningInfo mlDsaLegacy =
                    new V4Signature.SigningInfo(
                            digest,
                            new byte[] {0x01},
                            new byte[0],
                            new byte[] {0x01},
                            SignatureAlgorithm.ML_DSA.getId(),
                            new byte[] {0x01});

            // 1. ML-DSA signer in the legacy default slot is rejected.
            V4Signature mlDsaDefaultSig =
                    new V4Signature(
                            V4Signature.CURRENT_VERSION,
                            hashingInfo.toByteArray(),
                            new V4Signature.SigningInfos(mlDsaLegacy).toByteArray());
            File mlDsaDefaultFile =
                    writeTempIdsigFile(buildIdsigBytes(mlDsaDefaultSig, new byte[0], null));
            try {
                ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, mlDsaDefaultFile);
                assertTrue(result.containsErrors());
                assertFalse(result.verified);
                assertTrue(
                        anySignerHasError(result, ApkVerifier.Issue.V4_SIG_PQC_IN_LEGACY_SLOT));
            } finally {
                mlDsaDefaultFile.delete();
            }

            // 2. ML-DSA signer in a V4.1 SigningInfoBlock is rejected.
            V4Signature.SigningInfoBlock mlDsaV41Block =
                    new V4Signature.SigningInfoBlock(
                            APK_SIGNATURE_SCHEME_V31_BLOCK_ID, mlDsaLegacy.toByteArray());
            V4Signature mlDsaV41Sig =
                    new V4Signature(
                            V4Signature.CURRENT_VERSION,
                            hashingInfo.toByteArray(),
                            new V4Signature.SigningInfos(classicalDefault, mlDsaV41Block)
                                    .toByteArray());
            File mlDsaV41File =
                    writeTempIdsigFile(buildIdsigBytes(mlDsaV41Sig, new byte[0], null));
            try {
                ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, mlDsaV41File);
                assertTrue(result.containsErrors());
                assertFalse(result.verified);
                assertTrue(
                        anySignerHasError(result, ApkVerifier.Issue.V4_SIG_PQC_IN_LEGACY_SLOT));
            } finally {
                mlDsaV41File.delete();
            }

            // 3. ML-DSA signer in a V4.2 extension entry still verifies cleanly.
            byte[] entryPrefix =
                    V4ExtensionRegion.buildV1PrefixBytes(
                            APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 38, Integer.MAX_VALUE, 0, 1);
            V4Signature.SigningInfo mlDsaEntrySi =
                    signMlDsaSigningInfo(
                            ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME,
                            apk.size(),
                            hashingInfo,
                            digest,
                            entryPrefix);
            EntryV1 mlDsaEntry =
                    new EntryV1(
                            APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            38,
                            Integer.MAX_VALUE,
                            0,
                            Collections.singletonList(mlDsaEntrySi));
            V4Signature placeholderSig =
                    new V4Signature(
                            V4Signature.CURRENT_VERSION,
                            hashingInfo.toByteArray(),
                            new V4Signature.SigningInfos(V4Signature.SigningInfo.placeholder())
                                    .toByteArray());
            File mlDsaEntryFile =
                    writeTempIdsigFile(
                            buildIdsigBytes(
                                    placeholderSig,
                                    new byte[0],
                                    V4ExtensionRegion.serialize(
                                            Collections.singletonList(mlDsaEntry))));
            try {
                ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, mlDsaEntryFile);
                assertFalse(
                        "Expected ML-DSA V4.2 entry to verify, errors=" + result.getErrors(),
                        result.containsErrors());
                assertTrue(result.verified);
                assertEquals(1, result.v42Entries.size());
                assertEquals(1, result.v42Entries.get(0).signers.size());
            } finally {
                mlDsaEntryFile.delete();
            }
        } finally {
            if (addedProvider != null) {
                Security.removeProvider(addedProvider.getName());
            }
        }
    }

    private static V4Signature.SigningInfo signMlDsaSigningInfo(
            String signerResourceName,
            long apkSize,
            V4Signature.HashingInfo hashingInfo,
            byte[] apkDigest,
            byte[] entryPrefix)
            throws Exception {
        PrivateKey privateKey =
                Resources.toPrivateKey(ApkSignerTest.class, signerResourceName + ".pk8");
        X509Certificate cert =
                Resources.toCertificate(ApkSignerTest.class, signerResourceName + ".x509.pem");
        byte[] pubKeyBytes = ApkSigningBlockUtils.encodePublicKey(cert.getPublicKey());
        byte[] certBytes = cert.getEncoded();
        int algId = SignatureAlgorithm.ML_DSA.getId();
        V4Signature.SigningInfo unsignedInfo =
                new V4Signature.SigningInfo(
                        apkDigest, certBytes, new byte[0], pubKeyBytes, algId, new byte[0]);
        byte[] signedData =
                (entryPrefix == null)
                        ? V4Signature.getSignedData(apkSize, hashingInfo, unsignedInfo)
                        : V4Signature.getSignedDataV42(
                                apkSize, hashingInfo, unsignedInfo, entryPrefix);
        Signature sig = Signature.getInstance("ML-DSA");
        sig.initSign(privateKey);
        sig.update(signedData);
        byte[] sigBytes = sig.sign();
        return new V4Signature.SigningInfo(
                apkDigest, certBytes, new byte[0], pubKeyBytes, algId, sigBytes);
    }

    @Test
    public void testFlags_roundTripPrefixLayoutAndUnknownBitsAccepted() throws Exception {
        int[] flagValues = new int[] {0, ENTRY_FLAG_TARGETS_DEV_RELEASE, 0x2, 0x3, 0x80000000};
        List<EntryV1> entries = new ArrayList<>(flagValues.length);
        for (int i = 0; i < flagValues.length; i++) {
            entries.add(
                    new EntryV1(
                            APK_SIGNATURE_SCHEME_V31_BLOCK_ID,
                            37 + i,
                            37 + i,
                            flagValues[i],
                            Collections.singletonList(createSigningInfo(i + 1, 0x0103))));
        }

        byte[] regionBytes = V4ExtensionRegion.serialize(entries);
        byte[] idsigBytes = buildIdsigBytes(createLegacyV4Signature(), new byte[0], regionBytes);
        DataSource ds = DataSources.asDataSource(ByteBuffer.wrap(idsigBytes));
        ParseResult result = V4ExtensionRegion.parse(ds, V4Signature.readFrom(ds).getSecond());

        assertTrue(result.isPresent());
        assertEquals(flagValues.length, result.entries.size());
        for (int i = 0; i < flagValues.length; i++) {
            assertTrue(result.entries.get(i) instanceof EntryV1);
            EntryV1 parsed = (EntryV1) result.entries.get(i);
            assertEquals(flagValues[i], parsed.flags);
            assertEquals(
                    (flagValues[i] & ENTRY_FLAG_TARGETS_DEV_RELEASE) != 0,
                    parsed.targetsDevRelease());
            byte[] prefix = parsed.encodePrefix();
            assertEquals(ENTRY_V1_PREFIX_SIZE, prefix.length);
            ByteBuffer prefixBuf = ByteBuffer.wrap(prefix).order(ByteOrder.LITTLE_ENDIAN);
            assertEquals(ENTRY_VERSION_1, prefixBuf.getInt(0));
            assertEquals(APK_SIGNATURE_SCHEME_V31_BLOCK_ID, prefixBuf.getInt(4));
            assertEquals(37 + i, prefixBuf.getInt(8));
            assertEquals(37 + i, prefixBuf.getInt(12));
            assertEquals(flagValues[i], prefixBuf.getInt(16));
            assertEquals(1, prefixBuf.getInt(20));
        }

        // Unsupported entry_version preserves flags from the 20-byte selection prefix.
        byte[] rawUnsupported =
                buildRawEntryBytes(
                        2,
                        APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                        40,
                        Integer.MAX_VALUE,
                        0x3,
                        new byte[0]);
        byte[] unsupportedIdsig =
                buildIdsigBytes(
                        createLegacyV4Signature(),
                        new byte[0],
                        buildRawRegionBytes(Collections.singletonList(rawUnsupported)));
        DataSource unsupportedDs = DataSources.asDataSource(ByteBuffer.wrap(unsupportedIdsig));
        ParseResult unsupportedRes =
                V4ExtensionRegion.parse(
                        unsupportedDs, V4Signature.readFrom(unsupportedDs).getSecond());
        assertTrue(unsupportedRes.isPresent());
        assertEquals(1, unsupportedRes.entries.size());
        assertTrue(unsupportedRes.entries.get(0) instanceof UnsupportedEntry);
        assertEquals(0x3, unsupportedRes.entries.get(0).flags);
        assertTrue(unsupportedRes.entries.get(0).targetsDevRelease());
    }

    @Test
    public void testV4SchemeVerifier_unknownFlagBitsVerifiedAndPreserved() throws Exception {
        DataSource apk = Resources.toDataSource(ApkVerifierTest.class, "v3-only-with-stamp.apk");
        ApkSigningBlockUtils.VerityTreeAndDigest verity =
                ApkSigningBlockUtils.computeChunkVerityTreeAndDigest(
                        RunnablesExecutor.SINGLE_THREADED, apk, null);
        V4Signature.HashingInfo hashingInfo =
                new V4Signature.HashingInfo(
                        V4Signature.HASHING_ALGORITHM_SHA256,
                        V4Signature.LOG2_BLOCK_SIZE_4096_BYTES,
                        new byte[0],
                        verity.rootHash);
        byte[] digest = new byte[32];
        V4Signature placeholderSig =
                new V4Signature(
                        V4Signature.CURRENT_VERSION,
                        hashingInfo.toByteArray(),
                        new V4Signature.SigningInfos(V4Signature.SigningInfo.placeholder())
                                .toByteArray());

        for (int flags : new int[] {ENTRY_FLAG_TARGETS_DEV_RELEASE, 0x2, 0x3}) {
            byte[] prefix =
                    V4ExtensionRegion.buildV1PrefixBytes(
                            APK_SIGNATURE_SCHEME_V32_BLOCK_ID, 37, Integer.MAX_VALUE, flags, 1);
            V4Signature.SigningInfo si =
                    signRsaSigningInfo(
                            FIRST_RSA_2048_SIGNER_RESOURCE_NAME,
                            apk.size(),
                            hashingInfo,
                            digest,
                            prefix);
            EntryV1 entry =
                    new EntryV1(
                            APK_SIGNATURE_SCHEME_V32_BLOCK_ID,
                            37,
                            Integer.MAX_VALUE,
                            flags,
                            Collections.singletonList(si));
            File idsigFile =
                    writeTempIdsigFile(
                            buildIdsigBytes(
                                    placeholderSig,
                                    new byte[0],
                                    V4ExtensionRegion.serialize(Collections.singletonList(entry))));
            try {
                ApkSigningBlockUtils.Result result = V4SchemeVerifier.verify(apk, idsigFile);
                assertFalse("flags=" + flags, result.containsErrors());
                assertTrue("flags=" + flags, result.verified);
                assertTrue("flags=" + flags, result.getWarnings().isEmpty());
                assertEquals(1, result.v42Entries.size());
                assertEquals(flags, result.v42Entries.get(0).flags);
                assertEquals(1, result.v42Entries.get(0).signers.size());
            } finally {
                idsigFile.delete();
            }
        }
    }
}
