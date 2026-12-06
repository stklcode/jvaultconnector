/*
 * Copyright 2016-2026 Stefan Kalscheuer
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package de.stklcode.jvault.connector.internal;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Unit test for {@link RequestHelper}.
 */
class RequestHelperTest {

    /**
     * Path segments must be percent-encoded (RFC 3986), not form-encoded.
     * A space must become {@code %20}, because Vault reads {@code +} in a path as a literal plus sign.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', textBlock = """
        my-role       | my-role
        "my role"     | my%20role
        a+b           | a%2Bb
        a/b           | a%2Fb
        äöü           | %C3%A4%C3%B6%C3%BC
        "a b+c d"     | a%20b%2Bc%20d
        """)
    void encodePathSegmentTest(String input, String expected) {
        assertEquals(expected, RequestHelper.encode(input));
    }

    /**
     * Multi-segment paths keep their slashes, each segment is encoded.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', nullValues = "NULL", textBlock = """
        secret                | secret
        path/to/secret        | path/to/secret
        "path/to/my secret"   | path/to/my%20secret
        "a+b/c d"             | a%2Bb/c%20d
        äö/ü                  | %C3%A4%C3%B6/%C3%BC
        a?b/c#d               | a%3Fb/c%23d
        trailing/             | trailing/
        a//b                  | a//b
        NULL                  | ""
        """)
    void encodePathTest(String input, String expected) {
        assertEquals(expected, RequestHelper.encodePath(input));
    }
}
