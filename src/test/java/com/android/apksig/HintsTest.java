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

package com.android.apksig;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.android.apksig.Hints.ByteRange;
import com.android.apksig.Hints.PatternWithRange;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

@RunWith(JUnit4.class)
public class HintsTest {

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static int[] decodeRanges(byte[] encoded) {
        assertEquals(0, encoded.length % 8);
        ByteBuffer buf = ByteBuffer.wrap(encoded);
        int[] values = new int[encoded.length / 4];
        for (int i = 0; i < values.length; i++) {
            values[i] = buf.getInt();
        }
        return values;
    }

    @Test
    public void testParsePinPatterns_emptyAndBlankAndCommentsIgnored() {
        assertTrue(Hints.parsePinPatterns(new byte[0]).isEmpty());
        assertTrue(Hints.parsePinPatterns(utf8("\uFEFF")).isEmpty());
        assertTrue(Hints.parsePinPatterns(utf8("\n\n   \t  \r\n")).isEmpty());
        assertTrue(
                Hints.parsePinPatterns(
                                utf8(
                                        "\uFEFF# leading full-line comment with UTF-8 BOM\r\n"
                                                + "   # indented comment with CRLF\r\n"
                                                + "# standalone CR comment\r"
                                                + "\t#\n"))
                        .isEmpty());
    }

    @Test
    public void testParsePinPatterns_inlineCommentsCrlfAndMultiSpaceDelimiters() {
        String content =
                "\uFEFF# Generated pinlist\r\n"
                        + "\r\n"
                        + "  ^classes.*\\.dex$   # all dex files\r\n"
                        + "^resources\\.arsc$    0\t\t4096   # header page\r"
                        + "^resources\\.arsc$  8192   16384\n\n";

        List<PatternWithRange> patterns = Hints.parsePinPatterns(utf8(content));
        assertEquals(3, patterns.size());

        assertTrue(patterns.get(0).matcher("classes2.dex").matches());
        assertFalse(patterns.get(0).matcher("AndroidManifest.xml").matches());
        assertEquals(0L, patterns.get(0).offset);
        assertEquals(Long.MAX_VALUE, patterns.get(0).size);

        assertTrue(patterns.get(1).matcher("resources.arsc").matches());
        assertEquals(0L, patterns.get(1).offset);
        assertEquals(4096L, patterns.get(1).size);

        assertTrue(patterns.get(2).matcher("resources.arsc").matches());
        assertEquals(8192L, patterns.get(2).offset);
        assertEquals(8192L, patterns.get(2).size);

        List<PatternWithRange> bomOnPatternLine =
                Hints.parsePinPatterns(utf8("\uFEFF^classes.*\\.dex$\r\n"));
        assertEquals(1, bomOnPatternLine.size());
        assertTrue(bomOnPatternLine.get(0).matcher("classes.dex").matches());
    }

    @Test
    public void testParsePinPatterns_rejectsMalformedLinesAndInvalidRanges() {
        assertThrows(
                IllegalArgumentException.class,
                () -> Hints.parsePinPatterns(utf8("^resources\\.arsc$ 0\n")));
        assertThrows(
                IllegalArgumentException.class,
                () -> Hints.parsePinPatterns(utf8("^resources\\.arsc$ 0 4096 extra\n")));
        assertThrows(
                IllegalArgumentException.class,
                () -> Hints.parsePinPatterns(utf8("^resources\\.arsc$ -1 4096\n")));
        assertThrows(
                IllegalArgumentException.class,
                () -> Hints.parsePinPatterns(utf8("^resources\\.arsc$ 4096 4096\n")));
        assertThrows(
                IllegalArgumentException.class,
                () -> Hints.parsePinPatterns(utf8("^resources\\.arsc$ 8192 4096\n")));
        assertThrows(
                IllegalArgumentException.class,
                () -> Hints.parsePinPatterns(utf8("^resources\\.arsc$ abc 4096\n")));
        assertThrows(
                IllegalArgumentException.class,
                () -> Hints.parsePinPatterns(utf8("[unclosed\n")));
        assertThrows(
                IllegalArgumentException.class,
                () -> new PatternWithRange("^resources\\.arsc$", -1, 10));
        assertThrows(
                IllegalArgumentException.class,
                () -> new PatternWithRange("^resources\\.arsc$", 0, -5));
    }

    @Test
    public void testClampToAbsoluteByteRange() {
        PatternWithRange pattern = new PatternWithRange("^resources\\.arsc$", 4096, 8192);

        // Entry shorter than or equal to pattern offset returns null.
        assertNull(pattern.ClampToAbsoluteByteRange(new ByteRange(1000, 3000)));
        assertNull(pattern.ClampToAbsoluteByteRange(new ByteRange(1000, 5096)));

        // Empty entry or zero-size pattern returns null rather than an empty ByteRange.
        assertNull(
                new PatternWithRange("^resources\\.arsc$")
                        .ClampToAbsoluteByteRange(new ByteRange(1000, 1000)));
        assertNull(
                new PatternWithRange("^resources\\.arsc$", 0, 0)
                        .ClampToAbsoluteByteRange(new ByteRange(1000, 5000)));

        // Entry larger than offset + size is clamped to pattern size.
        ByteRange full = pattern.ClampToAbsoluteByteRange(new ByteRange(1000, 20000));
        assertEquals(5096L, full.start);
        assertEquals(13288L, full.end);

        // Entry ending inside pattern range is clamped to entry end.
        ByteRange partial = pattern.ClampToAbsoluteByteRange(new ByteRange(1000, 7000));
        assertEquals(5096L, partial.start);
        assertEquals(7000L, partial.end);
    }

    @Test
    public void testEncodeByteRangeList_coalescesAdjacentAndOverlappingForwardRanges() {
        List<ByteRange> ranges =
                Arrays.asList(
                        new ByteRange(0, 4096),
                        new ByteRange(4096, 8192), // adjacent
                        new ByteRange(6000, 12288), // overlapping
                        new ByteRange(12288, 12288), // empty, ignored
                        new ByteRange(20480, 24576), // disjoint forward
                        new ByteRange(16384, 18000), // intentional non-ascending order preserved
                        new ByteRange(
                                Integer.MAX_VALUE,
                                (long) Integer.MAX_VALUE + 4096), // unrepresentable >= 2 GiB start
                        new ByteRange(30000, Long.MAX_VALUE));

        int[] decoded = decodeRanges(Hints.encodeByteRangeList(ranges));
        assertArrayEquals(
                new int[] {
                    0, 12288,
                    20480, 4096,
                    16384, 1616,
                    30000, Integer.MAX_VALUE,
                },
                decoded);

        assertEquals(0, Hints.encodeByteRangeList(Collections.<ByteRange>emptyList()).length);
    }
}
