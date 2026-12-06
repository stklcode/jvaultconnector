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

package de.stklcode.jvault.connector;

import com.github.tomakehurst.wiremock.client.ResponseDefinitionBuilder;
import com.github.tomakehurst.wiremock.http.Fault;
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import de.stklcode.jvault.connector.exception.ConnectionException;
import de.stklcode.jvault.connector.exception.InvalidResponseException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.reflect.Field;
import java.time.Duration;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static com.github.tomakehurst.wiremock.stubbing.Scenario.STARTED;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for the retry behavior of the HTTP layer.
 *
 * @since 2.0.0
 */
@WireMockTest
class RequestRetryTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final String SEAL_STATUS = "/v1/sys/seal-status";
    private static final String OK_BODY = "{\"sealed\": false}";

    @ParameterizedTest(name = "status {0}")
    @ValueSource(ints = {412, 429, 500, 502, 503, 504})
    void retryableStatusTest(int status, WireMockRuntimeInfo wireMock) throws Exception {
        failOnceThenSucceed(aResponse().withStatus(status));

        try (var connector = connector(wireMock, 1)) {
            var res = assertDoesNotThrow(() -> connector.sys().sealStatus(), "Request not retried on status " + status);
            assertFalse(res.sealed(), "Unexpected response");
        }
        verify(2, getRequestedFor(urlEqualTo(SEAL_STATUS)));
    }

    @ParameterizedTest(name = "status {0}")
    @ValueSource(ints = {400, 403, 404, 501})
    void nonRetryableStatusTest(int status, WireMockRuntimeInfo wireMock) throws Exception {
        stubFor(get(urlEqualTo(SEAL_STATUS)).willReturn(aResponse().withStatus(status)));

        try (var connector = connector(wireMock, 3)) {
            assertThrows(Exception.class, () -> connector.sys().sealStatus(), "Request with status " + status + " succeeded");
        }
        verify(1, getRequestedFor(urlEqualTo(SEAL_STATUS)));
    }

    @Test
    void retriesExhaustedTest(WireMockRuntimeInfo wireMock) throws Exception {
        stubFor(get(urlEqualTo(SEAL_STATUS)).willReturn(
            aResponse().withStatus(503).withBody("{\"errors\":[\"Vault is sealed\"]}")
        ));

        try (var connector = connector(wireMock, 2)) {
            InvalidResponseException e = assertThrows(
                InvalidResponseException.class,
                () -> connector.sys().sealStatus(),
                "Request succeeded although all attempts failed"
            );
            assertEquals(503, e.getStatusCode(), "Unexpected status code");
            assertEquals("Vault is sealed", e.getResponse(), "Error of last response expected");
        }
        verify(3, getRequestedFor(urlEqualTo(SEAL_STATUS)));
    }

    @Test
    void noRetriesByDefaultTest(WireMockRuntimeInfo wireMock) throws Exception {
        stubFor(get(urlEqualTo(SEAL_STATUS)).willReturn(aResponse().withStatus(503)));

        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build()) {
            assertThrows(InvalidResponseException.class, () -> connector.sys().sealStatus());
        }
        verify(1, getRequestedFor(urlEqualTo(SEAL_STATUS)));
    }

    /**
     * POST requests are retried as well (for now).
     */
    @Test
    void postRetriedTest(WireMockRuntimeInfo wireMock) throws Exception {
        stubFor(post(urlEqualTo("/v1/secret/foo")).inScenario("retry")
            .whenScenarioStateIs(STARTED).willReturn(aResponse().withStatus(502)).willSetStateTo("ok"));
        stubFor(post(urlEqualTo("/v1/secret/foo")).inScenario("retry")
            .whenScenarioStateIs("ok").willReturn(aResponse().withStatus(204)));

        try (var connector = connector(wireMock, 1)) {
            setPrivate(connector, "authorized", true);
            assertDoesNotThrow(() -> connector.write("secret/foo", "bar"), "POST request not retried");
        }
        verify(2, postRequestedFor(urlEqualTo("/v1/secret/foo")).withRequestBody(equalToJson("{\"value\":\"bar\"}")));
    }

    @Test
    void connectionErrorRetriedTest(WireMockRuntimeInfo wireMock) throws Exception {
        failOnceThenSucceed(aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER));

        try (var connector = connector(wireMock, 1)) {
            assertDoesNotThrow(() -> connector.sys().sealStatus(), "Request not retried after connection reset");
        }
        verify(2, getRequestedFor(urlEqualTo(SEAL_STATUS)));
    }

    @Test
    void connectionErrorWithoutRetryTest(WireMockRuntimeInfo wireMock) throws Exception {
        failOnceThenSucceed(aResponse().withFault(Fault.CONNECTION_RESET_BY_PEER));

        try (var connector = connector(wireMock, 0)) {
            assertThrows(ConnectionException.class, () -> connector.sys().sealStatus());
        }
        verify(1, getRequestedFor(urlEqualTo(SEAL_STATUS)));
    }

    @Test
    void timeoutRetriedTest(WireMockRuntimeInfo wireMock) throws Exception {
        failOnceThenSucceed(aResponse().withStatus(200).withBody(OK_BODY).withFixedDelay(2000));

        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl())
            .withTimeout(Duration.ofMillis(500))
            .withNumberOfRetries(1)
            .build()) {
            shortenBackoff(connector);
            assertDoesNotThrow(() -> connector.sys().sealStatus(), "Request not retried after timeout");
        }
        verify(2, getRequestedFor(urlEqualTo(SEAL_STATUS)));
    }

    @Test
    void backoffTest(WireMockRuntimeInfo wireMock) throws Exception {
        stubFor(get(urlEqualTo(SEAL_STATUS)).willReturn(aResponse().withStatus(503)));

        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).withNumberOfRetries(3).build()) {
            setRequestHelperPrivate(connector, "retryBaseWait", Duration.ofMillis(100));
            setRequestHelperPrivate(connector, "retryMaxWait", Duration.ofMillis(300));

            long start = System.nanoTime();
            assertThrows(InvalidResponseException.class, () -> connector.sys().sealStatus());
            long elapsed = Duration.ofNanos(System.nanoTime() - start).toMillis();

            // Waits of at least 50 + 100 + 150 ms (half of 100, 200, 300 (capped)), at most 100 + 200 + 300 ms.
            assertTrue(elapsed >= 300, "Waited too short between retries: " + elapsed + " ms");
            assertTrue(elapsed < 3000, "Waited too long between retries: " + elapsed + " ms");
        }
        verify(4, getRequestedFor(urlEqualTo(SEAL_STATUS)));
    }

    @Test
    void retryAfterTest(WireMockRuntimeInfo wireMock) throws Exception {
        failOnceThenSucceed(aResponse().withStatus(429).withHeader("Retry-After", "1"));

        try (var connector = connector(wireMock, 1)) {
            setRequestHelperPrivate(connector, "retryMaxWait", Duration.ofSeconds(5));

            long start = System.nanoTime();
            assertDoesNotThrow(() -> connector.sys().sealStatus());
            long elapsed = Duration.ofNanos(System.nanoTime() - start).toMillis();

            assertTrue(elapsed >= 1000, "Retry-After header not respected: " + elapsed + " ms");
        }
    }

    @Test
    void retryAfterCappedTest(WireMockRuntimeInfo wireMock) throws Exception {
        failOnceThenSucceed(aResponse().withStatus(503).withHeader("Retry-After", "3600"));

        try (var connector = connector(wireMock, 1)) {
            long start = System.nanoTime();
            assertDoesNotThrow(() -> connector.sys().sealStatus());
            long elapsed = Duration.ofNanos(System.nanoTime() - start).toMillis();

            assertTrue(elapsed < 3000, "Retry-After header not capped to maximum wait: " + elapsed + " ms");
        }
    }

    @Test
    void interruptTest(WireMockRuntimeInfo wireMock) throws Exception {
        stubFor(get(urlEqualTo(SEAL_STATUS)).willReturn(aResponse().withStatus(503)));

        try (var connector = connector(wireMock, 3)) {
            Thread.currentThread().interrupt();
            try {
                assertThrows(ConnectionException.class, () -> connector.sys().sealStatus());
            } finally {
                assertTrue(Thread.interrupted(), "Interrupt flag not preserved");
            }
        }
        assertTrue(getAllServeEvents().size() <= 1, "Interrupted request was retried");
    }

    @Test
    void negativeRetriesTest() {
        var builder = HTTPVaultConnector.builder();
        assertThrows(IllegalArgumentException.class, () -> builder.withNumberOfRetries(-1));
    }

    /**
     * Stub the seal status endpoint to fail once with the given response and succeed afterward.
     */
    private static void failOnceThenSucceed(ResponseDefinitionBuilder failure) {
        stubFor(get(urlEqualTo(SEAL_STATUS)).inScenario("retry")
            .whenScenarioStateIs(STARTED).willReturn(failure).willSetStateTo("ok"));
        stubFor(get(urlEqualTo(SEAL_STATUS)).inScenario("retry")
            .whenScenarioStateIs("ok").willReturn(okJson(OK_BODY)));
    }

    /**
     * Build a connector with given number of retries and short backoff.
     */
    private static HTTPVaultConnector connector(WireMockRuntimeInfo wireMock, int retries) throws Exception {
        var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl())
            .withTimeout(TIMEOUT)
            .withNumberOfRetries(retries)
            .build();
        shortenBackoff(connector);
        return connector;
    }

    private static void shortenBackoff(HTTPVaultConnector connector) throws Exception {
        setRequestHelperPrivate(connector, "retryBaseWait", Duration.ofMillis(10));
        setRequestHelperPrivate(connector, "retryMaxWait", Duration.ofMillis(50));
    }

    private static void setRequestHelperPrivate(HTTPVaultConnector connector, String fieldName, Object value) throws Exception {
        Field request = HTTPVaultConnector.class.getDeclaredField("request");
        request.setAccessible(true);
        setPrivate(request.get(connector), fieldName, value);
    }

    private static void setPrivate(Object target, String fieldName, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(target, value);
    }
}
