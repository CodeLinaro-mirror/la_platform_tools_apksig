package com.android.apksig.internal.apk;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.android.apksig.AllTests;
import com.android.apksig.internal.util.Resources;
import com.android.apksig.util.DataSource;
import com.android.apksig.util.DataSources;
import com.android.apksig.util.RunnablesExecutor;
import com.android.apksig.util.RunnablesProvider;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.io.File;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.Future;

@RunWith(JUnit4.class)
public class ApkSigningBlockUtilsTest {
    @Rule public TemporaryFolder temporaryFolder = new TemporaryFolder();

    private static final int BASE = 255; // Intentionally not power of 2 to test properly

    DataSource[] dataSource;

    final Set<ContentDigestAlgorithm> algos = EnumSet.of(ContentDigestAlgorithm.CHUNKED_SHA512);

    @Before
    public void setUp() throws Exception {
        byte[] part1 = new byte[80 * 1024 * 1024 + 12345];
        for (int i = 0; i < part1.length; ++i) {
            part1[i] = (byte)(i % BASE);
        }

        File dataFile = temporaryFolder.newFile("fake.apk");

        try (FileOutputStream fos = new FileOutputStream(dataFile)) {
            fos.write(part1);
        }
        RandomAccessFile raf = new RandomAccessFile(dataFile, "r");

        byte[] part2 = new byte[1_500_000];
        for (int i = 0; i < part2.length; ++i) {
            part2[i] = (byte)(i % BASE);
        }
        byte[] part3 = new byte[30_000];
        for (int i = 0; i < part3.length; ++i) {
            part3[i] = (byte)(i % BASE);
        }
        dataSource = new DataSource[] {
                DataSources.asDataSource(raf),
                DataSources.asDataSource(ByteBuffer.wrap(part2)),
                DataSources.asDataSource(ByteBuffer.wrap(part3)),
        };
    }

    @Test
    public void testNewVersionMatchesOld() throws Exception {
        Map<ContentDigestAlgorithm, byte[]> outputContentDigestsOld =
                new EnumMap<>(ContentDigestAlgorithm.class);
        Map<ContentDigestAlgorithm, byte[]> outputContentDigestsNew =
                new EnumMap<>(ContentDigestAlgorithm.class);

        ApkSigningBlockUtils.computeOneMbChunkContentDigests(
                algos, dataSource, outputContentDigestsOld);

        ApkSigningBlockUtils.computeOneMbChunkContentDigests(
                RunnablesExecutor.SINGLE_THREADED,
                algos, dataSource, outputContentDigestsNew, null);

        assertEqualDigests(outputContentDigestsOld, outputContentDigestsNew);
    }

    @Test
    public void testNewVersionMatchesOld_withDirectByteBuffer() throws Exception {
        // Like a memory-mapped APK, from which chunks are hashed without being copied.
        ByteBuffer buffer = ByteBuffer.allocateDirect(3 * 1024 * 1024 + 12345);
        for (int i = 0; i < buffer.capacity(); ++i) {
            buffer.put(i, (byte) (i % BASE));
        }
        dataSource = new DataSource[] {DataSources.asDataSource(buffer)};

        testNewVersionMatchesOld();
    }

    @Test
    public void testMultithreadedVersionMatchesSinglethreaded() throws Exception {
        Map<ContentDigestAlgorithm, byte[]> outputContentDigests =
                new EnumMap<>(ContentDigestAlgorithm.class);
        Map<ContentDigestAlgorithm, byte[]> outputContentDigestsMultithreaded =
                new EnumMap<>(ContentDigestAlgorithm.class);

        ApkSigningBlockUtils.computeOneMbChunkContentDigests(
                RunnablesExecutor.SINGLE_THREADED,
                algos, dataSource, outputContentDigests, null);

        ApkSigningBlockUtils.computeOneMbChunkContentDigests(
                (RunnablesProvider provider) -> {
                    ForkJoinPool forkJoinPool = ForkJoinPool.commonPool();
                    int jobCount = forkJoinPool.getParallelism();
                    List<Future<?>> jobs = new ArrayList<>(jobCount);

                    for (int i = 0; i < jobCount; i++) {
                        jobs.add(forkJoinPool.submit(provider.createRunnable()));
                    }

                    try {
                        for (Future<?> future : jobs) {
                            future.get();
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new RuntimeException(e);
                    } catch (ExecutionException e) {
                        throw new RuntimeException(e);
                    }
                },
                algos, dataSource, outputContentDigestsMultithreaded, null);

        assertEqualDigests(outputContentDigestsMultithreaded, outputContentDigests);
    }

    @Test
    public void isPqcSigner_pqcSignerCertificate_returnsTrue() throws Exception {
        X509Certificate pqcCertificate =
                Resources.toCertificate(
                        AllTests.class, Resources.ML_DSA_65_CONSCRYPT_SIGNER_RESOURCE_NAME + ".x509.pem");

        assertTrue(ApkSigningBlockUtils.isPqcSigner(List.of(pqcCertificate)));
    }

    @Test
    public void isPqcSigner_notPqcSignerCertificate_returnsFalse() throws Exception {
        X509Certificate pqcCertificate =
                Resources.toCertificate(
                        AllTests.class,
                        Resources.FIRST_RSA_2048_SIGNER_RESOURCE_NAME + ".x509.pem");

        assertFalse(ApkSigningBlockUtils.isPqcSigner(List.of(pqcCertificate)));
    }

    @Test
    public void testVerityLeafHashesComputedWithContentDigests() throws Exception {
        Set<ContentDigestAlgorithm> algos =
                EnumSet.of(ContentDigestAlgorithm.CHUNKED_SHA256,
                        ContentDigestAlgorithm.CHUNKED_SHA512);
        Map<ContentDigestAlgorithm, byte[]> outputContentDigests =
                new EnumMap<>(ContentDigestAlgorithm.class);
        Map<ContentDigestAlgorithm, byte[]> outputContentDigestsWithLeaves =
                new EnumMap<>(ContentDigestAlgorithm.class);
        byte[] leafHashes = ApkSigningBlockUtils.newVerityLeafHashes(dataSource[0].size());

        ApkSigningBlockUtils.computeOneMbChunkContentDigests(
                RunnablesExecutor.SINGLE_THREADED, algos, dataSource, outputContentDigests, null);
        ApkSigningBlockUtils.computeOneMbChunkContentDigests(
                RunnablesExecutor.MULTI_THREADED,
                algos, dataSource, outputContentDigestsWithLeaves, leafHashes);

        assertEqualDigests(outputContentDigests, outputContentDigestsWithLeaves);
        // Leaves of the full 4 KB pages of dataSource[0] only.
        assertEquals(dataSource[0].size() / 4096 * 32, leafHashes.length);
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (int i = 0; i < leafHashes.length / 32; i++) {
            md.update(dataSource[0].getByteBuffer(i * 4096L, 4096));
            assertArrayEquals(
                    md.digest(), Arrays.copyOfRange(leafHashes, i * 32, (i + 1) * 32));
        }
    }

    private void assertEqualDigests(
            Map<ContentDigestAlgorithm, byte[]> d1, Map<ContentDigestAlgorithm, byte[]> d2) {
        assertEquals(d1.keySet(), d2.keySet());
        for (ContentDigestAlgorithm algo : d1.keySet()) {
            byte[] digest1 = d1.get(algo);
            byte[] digest2 = d2.get(algo);
            assertArrayEquals(digest1, digest2);
        }
    }
}
