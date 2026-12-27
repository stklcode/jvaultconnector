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

import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import com.github.tomakehurst.wiremock.matching.UrlPattern;
import com.github.tomakehurst.wiremock.stubbing.Scenario;
import de.stklcode.jvault.connector.exception.AuthorizationRequiredException;
import de.stklcode.jvault.connector.exception.ConnectionException;
import de.stklcode.jvault.connector.exception.InvalidResponseException;
import de.stklcode.jvault.connector.exception.PermissionDeniedException;
import de.stklcode.jvault.connector.model.PkiRequest;
import de.stklcode.jvault.connector.model.Token;
import de.stklcode.jvault.connector.model.response.AuthResponse;
import de.stklcode.jvault.connector.model.response.CredentialsResponse;
import de.stklcode.jvault.connector.model.response.SecretResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.function.ThrowingConsumer;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.net.ServerSocket;
import java.net.URISyntaxException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Collections;
import java.util.Map;
import java.util.concurrent.TimeoutException;
import java.util.stream.Stream;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.junit.jupiter.api.Assertions.*;

/**
 * JUnit test for HTTP Vault connector.
 * This test suite contains tests that do not require connection to an actual Vault instance.
 *
 * @author Stefan Kalscheuer
 * @since 0.7.0
 */
@WireMockTest
class HTTPVaultConnectorTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    @Test
    void readDbCredentialsTest(WireMockRuntimeInfo wireMock) throws Exception {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).build()) {
            authorize(connector, "test-token");

            mockHttpResponse(
                "/v1/database/creds/my-role",
                200,
                """
                    {
                      "lease_id": "database/creds/my-role/abcd1234",
                      "lease_duration": 3600,
                      "renewable": true,
                      "data": {
                        "username": "test-user",
                        "password": "s3cr3t"
                      }
                    }
                    """,
                "application/json"
            );

            CredentialsResponse res = assertDoesNotThrow(
                () -> connector.db("database").readCredentials("my-role"),
                "readCredentials() should not fail"
            );

            assertEquals("test-user", res.username(), "unexpected username");
            assertEquals("s3cr3t", res.password(), "unexpected password");
            assertEquals("database/creds/my-role/abcd1234", res.leaseId(), "unexpected lease ID");
            assertEquals(3600, res.leaseDuration(), "unexpected lease duration");
            assertTrue(res.renewable(), "expected renewable lease");
        }
    }

    @Test
    void renewTest(WireMockRuntimeInfo wireMock) throws Exception {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).build()) {
            authorize(connector, "test-token");

            // Response as returned by Vault, without data.
            mockHttpResponse(
                "/v1/sys/leases/renew",
                200,
                """
                    {
                      "request_id": "a1b2c3d4-0000-0000-0000-000000000000",
                      "lease_id": "database/creds/my-role/abcd1234",
                      "renewable": true,
                      "lease_duration": 7200
                    }
                    """,
                "application/json"
            );

            // Renew with increment.
            SecretResponse res = assertDoesNotThrow(
                () -> connector.renew("database/creds/my-role/abcd1234", 7200),
                "renew() should not fail"
            );
            verify(
                putRequestedFor(urlEqualTo("/v1/sys/leases/renew"))
                    .withHeader("X-Vault-Token", equalTo("test-token"))
                    .withRequestBody(equalToJson(
                        "{\"lease_id\":\"database/creds/my-role/abcd1234\",\"increment\":\"7200\"}"
                    ))
            );
            assertEquals("a1b2c3d4-0000-0000-0000-000000000000", res.requestId(), "unexpected request ID");
            assertEquals("database/creds/my-role/abcd1234", res.leaseId(), "unexpected lease ID");
            assertEquals(7200, res.leaseDuration(), "unexpected lease duration");
            assertTrue(res.renewable(), "expected renewable lease");
            assertNotNull(res.data(), "data should not be null");
            assertTrue(res.data().isEmpty(), "expected empty data");
            assertNull(res.metadata(), "unexpected metadata");

            // Renew without increment, i.e. the parameter is omitted.
            assertDoesNotThrow(
                () -> connector.renew("database/creds/my-role/abcd1234"),
                "renew() without increment should not fail"
            );
            verify(
                putRequestedFor(urlEqualTo("/v1/sys/leases/renew"))
                    .withRequestBody(equalToJson("{\"lease_id\":\"database/creds/my-role/abcd1234\"}"))
            );
        }
    }

    @Test
    void createTokenTest(WireMockRuntimeInfo wireMock) throws Exception {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).build()) {
            authorize(connector, "test-token");

            stubFor(post(urlEqualTo("/v1/auth/token/create")).willReturn(
                aResponse().withStatus(200).withHeader("Content-Type", "application/json").withBody(
                    """
                    {
                      "auth": {
                        "client_token": "test-id",
                        "policies": ["default"],
                        "token_policies": ["default"],
                        "renewable": false,
                        "lease_duration": 0,
                        "token_type": "service",
                        "orphan": false
                      }
                    }
                    """)));

            stubFor(post(urlEqualTo("/v1/auth/token/create-orphan")).willReturn(
                aResponse().withStatus(200).withHeader("Content-Type", "application/json").withBody(
                    """
                    {
                      "auth": {
                        "client_token": "orphan-id",
                        "policies": ["default"],
                        "token_policies": ["default"],
                        "renewable": false,
                        "lease_duration": 0,
                        "token_type": "service",
                        "orphan": true
                      }
                    }
                    """)));

            AuthResponse res = assertDoesNotThrow(
                () -> connector.token().create(Token.builder().build()),
                "token().create() should not fail"
            );
            assertEquals("test-id", res.auth().clientToken(), "unexpected token ID");
            assertFalse(res.auth().orphan(), "token should not be orphan");

             res = assertDoesNotThrow(
                () -> connector.token().create(Token.builder().build(), false),
                "token().create() should not fail"
            );
            assertEquals("test-id", res.auth().clientToken(), "unexpected token ID with orphan=false");
            assertFalse(res.auth().orphan(), "token should not be orphan");

             res = assertDoesNotThrow(
                () -> connector.token().create(Token.builder().build(), true),
                "token().create() should not fail"
            );
            assertEquals("orphan-id", res.auth().clientToken(), "unexpected token ID with orphan=true");
            assertTrue(res.auth().orphan(), "token should be orphan");


        }
    }

    /**
     * Test exceptions thrown during request.
     */
    @Test
    void requestExceptionTest(WireMockRuntimeInfo wireMock) throws IOException, URISyntaxException {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build()) {
            // Test invalid response code.
            final int responseCode = 400;
            mockHttpResponse(responseCode, "", "application/json");
            InvalidResponseException e = assertThrows(
                InvalidResponseException.class,
                () -> connector.sys().getHealth(),
                "Querying health status succeeded on invalid instance"
            );
            assertEquals("Invalid response code", e.getMessage(), "Unexpected exception message");
            assertEquals(responseCode, e.getStatusCode(), "Unexpected status code in exception");
            assertNull(e.getResponse(), "Response message where none was expected");

            // Simulate permission denied response.
            mockHttpResponse(responseCode, "{\"errors\":[\"permission denied\"]}", "application/json");
            assertThrows(
                PermissionDeniedException.class,
                () -> connector.sys().getHealth(),
                "Querying health status succeeded on invalid instance"
            );
        }

        // Test exception thrown during request.
        int closedPort;
        try (
            ServerSocket s = new ServerSocket(0);
            var connector = HTTPVaultConnector.builder("http://localhost:" + s.getLocalPort() + "/").withTimeout(TIMEOUT).build()
        ) {
            var e = assertThrows(
                ConnectionException.class,
                () -> connector.sys().getHealth(),
                "Querying health status succeeded on invalid instance"
            );
            assertEquals("Request to Vault server timed out", e.getMessage(), "Unexpected exception message");
            assertInstanceOf(TimeoutException.class, e.getCause(), "Unexpected cause");
            // Memorize the port that will be closed after this block.
            closedPort = s.getLocalPort();
        }

        try (var connector = HTTPVaultConnector.builder("http://localhost:" + closedPort + "/").withTimeout(TIMEOUT).build()) {
            var e = assertThrows(
                ConnectionException.class,
                () -> connector.sys().getHealth(),
                "Querying health status succeeded on invalid instance"
            );
            assertEquals("Unable to connect to Vault server", e.getMessage(), "Unexpected exception message");
            assertInstanceOf(IOException.class, e.getCause(), "Unexpected cause");
        }

        // Now simulate a failing request that succeeds on second try.
        try (var connector3 = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withNumberOfRetries(1).withTimeout(TIMEOUT).build()) {
            resetAllRequests();
            mockFailOnceThenSucceed();
            assertDoesNotThrow(() -> connector3.sys().getHealth(), "Request failed unexpectedly");
            verify(2, anyRequestedFor(anyUrl()));
        }
    }

    /**
     * Test error responses with malformed or incomplete error body (#5).
     */
    @ParameterizedTest
    @CsvSource(textBlock = """
        {},error response
        null,null
        {"errors":null},error response
        {"errors":[]},error response
        {"errors":["test error"]},test error
        """)
    void malformedErrorResponseTest(String body, String expectedResponse, WireMockRuntimeInfo wireMock) throws Exception {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build()) {
            mockHttpResponse(400, body, "application/json");
            InvalidResponseException e = assertThrows(
                InvalidResponseException.class,
                () -> connector.sys().sealStatus(),
                "Expected InvalidResponseException for error body " + body
            );
            assertEquals(400, e.getStatusCode(), "Unexpected status code in exception");
            assertEquals(expectedResponse, e.getResponse(), "Unexpected response message in exception");
        }
    }

    /**
     * Login responses without authentication data must be rejected, the connector stays unauthorized.
     */
    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"auth\": null}", "{\"auth\": {\"client_token\": null}}"})
    void missingAuthDataTest(String body, WireMockRuntimeInfo wireMock) throws Exception {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build()) {
            mockHttpResponse(200, body, "application/json");

            assertThrows(InvalidResponseException.class, () -> connector.authUserPass("user", "pass"), "authUserPass() accepted " + body);
            assertFalse(connector.isAuthorized(), "Connector authorized after authUserPass() without auth data");

            assertThrows(InvalidResponseException.class, () -> connector.authAppRole("role", "secret"), "authAppRole() accepted " + body);
            assertFalse(connector.isAuthorized(), "Connector authorized after authAppRole() without auth data");

            assertThrows(InvalidResponseException.class, () -> connector.authJwt("role", "jwt"), "authJwt() accepted " + body);
            assertFalse(connector.isAuthorized(), "Connector authorized after authJwt() without auth data");
        }
    }

    /**
     * Test JWT login request, the role is optional.
     */
    @Test
    void authJwtTest(WireMockRuntimeInfo wireMock) throws Exception {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build()) {
            mockHttpResponse(200, "{\"auth\": {\"client_token\": \"test-token\", \"lease_duration\": 3600}}", "application/json");

            AuthResponse res = connector.authJwt("my-role", "my.jwt");
            assertEquals("test-token", res.auth().clientToken(), "Unexpected client token");
            assertTrue(connector.isAuthorized(), "Connector not authorized after authJwt()");
            verify(postRequestedFor(urlEqualTo("/v1/auth/jwt/login"))
                .withRequestBody(equalToJson("{\"role\": \"my-role\", \"jwt\": \"my.jwt\"}")));

            // Without role, the property must be omitted.
            connector.authJwt(null, "my.jwt");
            verify(postRequestedFor(urlEqualTo("/v1/auth/jwt/login"))
                .withRequestBody(equalToJson("{\"jwt\": \"my.jwt\"}")));
        }
    }

    /**
     * A failed token login keeps the previous authorization state.
     */
    @Test
    void failedAuthTokenKeepsStateTest(WireMockRuntimeInfo wireMock) throws Exception {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build()) {
            // Not authorized before, not authorized after failed login.
            mockHttpResponse(403, "{\"errors\":[\"permission denied\"]}", "application/json");
            assertThrows(PermissionDeniedException.class, () -> connector.authToken("invalid-token"));
            assertFalse(connector.isAuthorized(), "Connector authorized after failed token login");

            // Authorized before, still authorized with the previous token after failed login.
            authorize(connector, "valid-token");
            assertThrows(PermissionDeniedException.class, () -> connector.authToken("invalid-token"));
            assertTrue(connector.isAuthorized(), "Authorization lost after failed token login");

            resetAllRequests();
            mockHttpResponse(200, "{\"data\":{\"keys\":[]}}", "application/json");
            assertDoesNotThrow(() -> connector.list("secret"));
            verify(getRequestedFor(anyUrl()).withHeader("X-Vault-Token", equalTo("valid-token")));
        }
    }

    /**
     * While a token login is in progress, concurrent requests keep using the previous token.
     * The new token is applied only after it has been verified.
     */
    @Test
    void authTokenInProgressTest(WireMockRuntimeInfo wireMock) throws Exception {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build()) {
            authorize(connector, "valid-token");
            stubFor(get(urlPathEqualTo("/v1/auth/token/lookup-self")).willReturn(
                aResponse().withStatus(403).withFixedDelay(1000)
            ));
            stubFor(get(urlPathEqualTo("/v1/secret/")).willReturn(okJson("{\"data\":{\"keys\":[]}}")));

            var login = java.util.concurrent.CompletableFuture.runAsync(() ->
                assertThrows(PermissionDeniedException.class, () -> connector.authToken("unverified-token"))
            );
            // Wait until the login request has reached the server.
            long deadline = System.currentTimeMillis() + 5000;
            while (findAll(getRequestedFor(urlPathEqualTo("/v1/auth/token/lookup-self"))).isEmpty()
                && System.currentTimeMillis() < deadline) {
                Thread.onSpinWait();
            }

            assertDoesNotThrow(() -> connector.list("secret"));
            login.get(5, java.util.concurrent.TimeUnit.SECONDS);

            verify(getRequestedFor(urlPathEqualTo("/v1/secret/")).withHeader("X-Vault-Token", equalTo("valid-token")));
            verify(0, getRequestedFor(urlPathEqualTo("/v1/secret/")).withHeader("X-Vault-Token", equalTo("unverified-token")));
        }
    }

    /**
     * Concurrent logins and requests always see a consistent authorization state.
     * Each login replaces token and expiration together, so a request never uses a reset or half-updated state.
     */
    @Test
    void concurrentAuthTest(WireMockRuntimeInfo wireMock) throws Exception {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build()) {
            stubFor(post(urlPathMatching("/v1/auth/userpass/login/.*")).willReturn(okJson(
                "{\"auth\":{\"client_token\":\"token-1\",\"lease_duration\":3600}}"
            )));
            stubFor(get(urlPathEqualTo("/v1/secret/")).willReturn(okJson("{\"data\":{\"keys\":[]}}")));
            connector.authUserPass("user", "pass");

            int threads = 8;
            int iterations = 50;
            var pool = java.util.concurrent.Executors.newFixedThreadPool(threads);
            try {
                var futures = new java.util.ArrayList<java.util.concurrent.Future<?>>();
                for (int t = 0; t < threads; t++) {
                    boolean login = t % 2 == 0;
                    futures.add(pool.submit(() -> {
                        for (int i = 0; i < iterations; i++) {
                            if (login) {
                                connector.authUserPass("user", "pass");
                            } else {
                                connector.list("secret");
                            }
                            assertTrue(connector.isAuthorized(), "Connector unauthorized during concurrent logins");
                        }
                        return null;
                    }));
                }
                for (var f : futures) {
                    f.get(30, java.util.concurrent.TimeUnit.SECONDS);
                }
            } finally {
                pool.shutdownNow();
            }

            // All requests carried the token, none was sent without.
            verify(0, getRequestedFor(urlPathEqualTo("/v1/secret/")).withoutHeader("X-Vault-Token"));
            verify(threads / 2 * iterations, getRequestedFor(urlPathEqualTo("/v1/secret/")).withHeader("X-Vault-Token", equalTo("token-1")));
        }
    }

    /**
     * Issuing and revoking certificates requires authorization, reading CA certificates does not.
     */
    @Test
    void pkiAuthorizationTest(WireMockRuntimeInfo wireMock) throws Exception {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build()) {
            mockHttpResponse(200, "{\"data\":{\"certificate\":\"cert\"}}", "application/json");
            var pki = connector.pki();
            var req = PkiRequest.builder().build();

            assertThrows(AuthorizationRequiredException.class, () -> pki.generateCertificateAndKey("role", req));
            assertThrows(AuthorizationRequiredException.class, () -> pki.generateCertificateAndKey("issuer", "role", req));
            assertThrows(AuthorizationRequiredException.class, () -> pki.revokeBySerial("01:02"));
            assertThrows(AuthorizationRequiredException.class, () -> pki.revokeCertificate("cert"));
            verify(0, anyRequestedFor(anyUrl()));

            assertDoesNotThrow(pki::readCaCert, "Reading CA certificate requires authorization");
            assertDoesNotThrow(() -> pki.readIssuerCert("default"), "Reading issuer certificate requires authorization");
            verify(2, getRequestedFor(anyUrl()).withoutHeader("X-Vault-Token"));
        }
    }

    /**
     * A login without (positive) lease duration yields a token that does not expire.
     */
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"\"lease_duration\": 0, ", "", "\"lease_duration\": null, ", "\"lease_duration\": 3600, "})
    void leaseDurationTest(String lease, WireMockRuntimeInfo wireMock) throws Exception {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build()) {
            mockHttpResponse(200, "{\"auth\": {" + lease + "\"client_token\": \"test-token\"}}", "application/json");

            assertDoesNotThrow(() -> connector.authUserPass("user", "pass"), "Login failed");
            Thread.sleep(20);   // Ensure the clock has moved on, so an expiry of "now" would be detected.
            assertTrue(connector.isAuthorized(), "Connector not authorized after login");
        }
    }

    /**
     * Test constructors of the {@link HTTPVaultConnector} class.
     */
    @Test
    void constructorTest() throws IOException, CertificateException, URISyntaxException {
        final String url = "https://vault.example.net/test/v1/";
        final String hostname = "vault.example.com";
        final Integer port = 1337;
        final String prefix = "/custom/prefix/";
        final int retries = 42;
        final String expectedNoTls = "http://" + hostname + ":8200/v1/";
        final String expectedCustomPort = "https://" + hostname + ":" + port + "/v1/";
        final String expectedCustomPrefix = "https://" + hostname + ":" + port + prefix;
        X509Certificate trustedCaCert;

        try (InputStream is = getClass().getResourceAsStream("/tls/ca.pem")) {
            trustedCaCert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(is);
        }

        // Most basic constructor with complete API URL (path ending with /v1 is used as is).
        HTTPVaultConnector connector = HTTPVaultConnector.builder(url).build();
        assertEquals(url, getRequestHelperPrivate(connector, "baseURL"), "Unexpected base URL");

        // Now override TLS usage.
        connector = HTTPVaultConnector.builder().withHost(hostname).withoutTLS().build();
        assertEquals(expectedNoTls, getRequestHelperPrivate(connector, "baseURL"), "Unexpected base URL with TLS disabled");

        // Specify custom port.
        connector = HTTPVaultConnector.builder().withHost(hostname).withTLS().withPort(port).build();
        assertEquals(expectedCustomPort, getRequestHelperPrivate(connector, "baseURL"), "Unexpected base URL with custom port");

        // Specify custom prefix.
        connector = HTTPVaultConnector.builder().withHost(hostname).withTLS().withPort(port).withPrefix(prefix).build();
        assertEquals(expectedCustomPrefix, getRequestHelperPrivate(connector, "baseURL"), "Unexpected base URL with custom prefix");
        assertNull(getRequestHelperPrivate(connector, "trustedCaCert"), "Trusted CA cert set, but not specified");

        // Specify number of retries.
        connector = HTTPVaultConnector.builder(url).withTrustedCA(trustedCaCert).withNumberOfRetries(retries).build();
        assertEquals(retries, getRequestHelperPrivate(connector, "retries"), "Number of retries not set correctly");

        // Test TLS version (#22).
        assertEquals("TLS", getRequestHelperPrivate(connector, "tlsVersion"), "TLS version should be 1.2 if not specified");
        // Now override.
        connector = HTTPVaultConnector.builder(url).withTrustedCA(trustedCaCert).withNumberOfRetries(retries).withTLS("TLSv1.3").build();
        assertEquals("TLSv1.3", getRequestHelperPrivate(connector, "tlsVersion"), "Overridden TLS version 1.3 not correct");
    }

    /**
     * This test is designed to test exceptions caught and thrown by seal-methods if Vault is not reachable.
     */
    @Test
    void sealExceptionTest() throws IOException, URISyntaxException {
        // Simulate no connection.
        VaultConnector connector;
        try (ServerSocket s = new ServerSocket(0)) {
            connector = HTTPVaultConnector.builder("http://localhost:" + s.getLocalPort()).withTimeout(TIMEOUT).build();
        }
        ConnectionException e = assertThrows(
            ConnectionException.class,
            () -> connector.sys().sealStatus(),
            "Querying seal status succeeded on invalid instance"
        );
        assertEquals("Unable to connect to Vault server", e.getMessage(), "Unexpected exception message");
    }

    /**
     * This test is designed to test exceptions caught and thrown by seal-methods if Vault is not reachable.
     */
    @Test
    void healthExceptionTest() throws IOException, URISyntaxException {
        // Simulate no connection.
        HTTPVaultConnector connector;
        try (ServerSocket s = new ServerSocket(0)) {
            connector = HTTPVaultConnector.builder("http://localhost:" + s.getLocalPort() + "/").withTimeout(TIMEOUT).build();
        }
        ConnectionException e = assertThrows(
            ConnectionException.class,
            () -> connector.sys().getHealth(),
            "Querying health status succeeded on invalid instance"
        );
        assertEquals("Unable to connect to Vault server", e.getMessage(), "Unexpected exception message");
    }

    /**
     * Test behavior on unparsable responses.
     */
    @Test
    void parseExceptionTest(WireMockRuntimeInfo wireMock) throws URISyntaxException {
        HTTPVaultConnector connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build();
        // Mock authorization.
        authorize(connector, "test-token");
        // Mock response.
        mockHttpResponse(200, "invalid", "application/json");

        // Now test the methods.
        assertParseError(() -> connector.sys().sealStatus(), "sys().sealStatus() succeeded on invalid instance");
        assertParseError(() -> connector.sys().unseal("key"), "sys().unseal() succeeded on invalid instance");
        assertParseError(() -> connector.sys().getHealth(), "sys().getHealth() succeeded on invalid instance");
        assertParseError(() -> connector.sys().getAuthBackends(), "sys().getAuthBackends() succeeded on invalid instance");
        assertParseError(() -> connector.authToken("token"), "authToken() succeeded on invalid instance");
        assertParseError(() -> connector.appRole().lookup("roleName"), "appRole().lookup() succeeded on invalid instance");
        assertParseError(() -> connector.appRole().getRoleID("roleName"), "appRole().getRoleID() succeeded on invalid instance");
        assertParseError(() -> connector.appRole().createSecret("roleName"), "appRole().createSecret() succeeded on invalid instance");
        assertParseError(() -> connector.appRole().lookupSecret("roleName", "secretID"), "appRole().lookupSecret() succeeded on invalid instance");
        assertParseError(() -> connector.appRole().listRoles(), "appRole().listRoles() succeeded on invalid instance");
        assertParseError(() -> connector.appRole().listSecrets("roleName"), "appRole().listSecrets() succeeded on invalid instance");
        assertParseError(() -> connector.read("key"), "read() succeeded on invalid instance");
        assertParseError(() -> connector.list("path"), "list() succeeded on invalid instance");
        assertParseError(() -> connector.renew("leaseID"), "renew() succeeded on invalid instance");
        assertParseError(() -> connector.token().lookup("token"), "token().lookup() succeeded on invalid instance");
    }

    private void assertParseError(Executable executable, String message) {
        InvalidResponseException e = assertThrows(InvalidResponseException.class, executable, message);
        assertEquals("Unable to parse response", e.getMessage(), "Unexpected exception message");
    }

    /**
     * Test requests that expect an empty response with code 204, but receive a 200 body.
     */
    @Test
    void nonEmpty204ResponseTest(WireMockRuntimeInfo wireMock) throws URISyntaxException {
        HTTPVaultConnector connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build();
        // Mock authorization.
        authorize(connector, "test-token");
        // Mock response.
        mockHttpResponse(200, "{}", "application/json");

        // Now test the methods expecting a 204.
        assertThrows(
            InvalidResponseException.class,
            () -> connector.appRole().create("appID", Collections.singletonList("policy")),
            "appRole().create() with 200 response succeeded"
        );

        assertThrows(
            InvalidResponseException.class,
            () -> connector.delete("roleName"),
            "appRole().delete() with 200 response succeeded"
        );

        assertThrows(
            InvalidResponseException.class,
            () -> connector.appRole().setRoleID("roleName", "roleID"),
            "appRole().setRoleID() with 200 response succeeded"
        );

        assertThrows(
            InvalidResponseException.class,
            () -> connector.appRole().destroySecret("roleName", "secretID"),
            "appRole().destroySecret() with 200 response succeeded"
        );

        assertThrows(
            InvalidResponseException.class,
            () -> connector.appRole().destroySecret("roleName", "secretUD"),
            "appRole().destroySecret() with 200 response succeeded"
        );

        assertThrows(
            InvalidResponseException.class,
            () -> connector.delete("key"),
            "delete() with 200 response succeeded"
        );

        assertThrows(
            InvalidResponseException.class,
            () -> connector.revoke("leaseID"),
            "destroyAppRoleSecret() with 200 response succeeded"
        );
    }

    /**
     * Names inserted into the request path must be percent-encoded, i.e. a space becomes {@code %20}.
     * Vault reads a {@code +} in the path as a literal plus sign, so form encoding addresses a different object.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("pathEncodingCases")
    void pathEncodingTest(String name, ThrowingConsumer<HTTPVaultConnector> call, String expectedUrl,
                          WireMockRuntimeInfo wireMock) throws Throwable {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build()) {
            authorize(connector, "test-token");
            mockHttpResponse(200, "{}", "application/json");

            try {
                call.accept(connector);
            } catch (InvalidResponseException ignored) {
                // Response content does not matter, only the requested URL.
            }

            verify(anyRequestedFor(urlEqualTo(expectedUrl)));
        }
    }

    static Stream<Arguments> pathEncodingCases() {
        return Stream.of(
            Arguments.of(
                "appRole().lookup()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.appRole().lookup("my role"),
                "/v1/auth/approle/role/my%20role"
            ),
            Arguments.of(
                "token().readRole()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.token().readRole("my role"),
                "/v1/auth/token/roles/my%20role"
            ),
            Arguments.of(
                "transit().encrypt()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.transit().encrypt("my key", "data"),
                "/v1/transit/encrypt/my%20key"
            ),
            Arguments.of(
                "revoke()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.revoke("my lease"),
                "/v1/sys/leases/revoke/my%20lease"
            ),
            Arguments.of(
                "appRole().lookup() with plus sign",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.appRole().lookup("a+b"),
                "/v1/auth/approle/role/a%2Bb"
            ),
            Arguments.of(
                "kv2().readData()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.kv2("kv").readData("path/to/my secret"),
                "/v1/kv/data/path/to/my%20secret"
            ),
            Arguments.of(
                "kv2().readVersion()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.kv2("kv").readVersion("path/to/my secret", 2),
                "/v1/kv/data/path/to/my%20secret?version=2"
            ),
            Arguments.of(
                "kv2().readMetadata()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.kv2("kv").readMetadata("path/to/my secret"),
                "/v1/kv/metadata/path/to/my%20secret"
            ),
            Arguments.of(
                "kv2().updateMetadata()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.kv2("kv").updateMetadata("path/to/my secret", 5, false),
                "/v1/kv/metadata/path/to/my%20secret"
            ),
            Arguments.of(
                "kv2().writeData()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.kv2("kv").writeData("path/to/my secret", Map.of("k", "v")),
                "/v1/kv/data/path/to/my%20secret"
            ),
            Arguments.of(
                "kv2().deleteLatestVersion()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.kv2("kv").deleteLatestVersion("path/to/my secret"),
                "/v1/kv/data/path/to/my%20secret"
            ),
            Arguments.of(
                "kv2().deleteAllVersions()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.kv2("kv").deleteAllVersions("path/to/my secret"),
                "/v1/kv/metadata/path/to/my%20secret"
            ),
            Arguments.of(
                "kv2().deleteVersions()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.kv2("kv").deleteVersions("path/to/my secret", 1),
                "/v1/kv/delete/path/to/my%20secret"
            ),
            Arguments.of(
                "kv2().undeleteVersions()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.kv2("kv").undeleteVersions("path/to/my secret", 1),
                "/v1/kv/undelete/path/to/my%20secret"
            ),
            Arguments.of(
                "kv2().destroyVersions()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.kv2("kv").destroyVersions("path/to/my secret", 1),
                "/v1/kv/destroy/path/to/my%20secret"
            ),
            Arguments.of(
                "read()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.read("secret/path/to/my secret"),
                "/v1/secret/path/to/my%20secret"
            ),
            Arguments.of(
                "list()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.list("secret/my path"),
                "/v1/secret/my%20path/?list=true"
            ),
            Arguments.of(
                "write()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.write("secret/path/to/my secret", "value"),
                "/v1/secret/path/to/my%20secret"
            ),
            Arguments.of(
                "delete()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.delete("secret/path/to/my secret"),
                "/v1/secret/path/to/my%20secret"
            ),
            Arguments.of(
                "read() with special characters",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.read("secret/a+b/c?d#e"),
                "/v1/secret/a%2Bb/c%3Fd%23e"
            ),
            Arguments.of(
                "revoke() with lease path",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.revoke("database/creds/my-role/abc123"),
                "/v1/sys/leases/revoke/database/creds/my-role/abc123"
            ),
            Arguments.of(
                "db().readCredentials() with nested mount",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.db("team/database").readCredentials("my role"),
                "/v1/team/database/creds/my%20role"
            ),
            Arguments.of(
                "kv2().readData() with nested mount and special characters",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.kv2("team/kv").readData("a+b/c?d"),
                "/v1/team/kv/data/a%2Bb/c%3Fd"
            ),
            Arguments.of(
                "kv2() with leading and trailing slash in mount",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.kv2("/kv/").readData("secret"),
                "/v1/kv/data/secret"
            ),
            Arguments.of(
                "transit() with custom mount",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.transit("transit-prod").decrypt("my key", "vault:v1:x"),
                "/v1/transit-prod/decrypt/my%20key"
            ),
            Arguments.of(
                "transit().hash() with custom mount",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.transit("team/transit").hash("sha2-256", "data"),
                "/v1/team/transit/hash/sha2-256"
            ),
            Arguments.of(
                "pki().generateCertificateAndKey()",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.pki().generateCertificateAndKey("my role", PkiRequest.builder().build()),
                "/v1/pki/issue/my%20role"
            ),
            Arguments.of(
                "pki() with custom mount, issue",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.pki("pki_int").generateCertificateAndKey("my role", PkiRequest.builder().build()),
                "/v1/pki_int/issue/my%20role"
            ),
            Arguments.of(
                "pki() with custom mount, issue with issuer",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.pki("pki_int").generateCertificateAndKey("my issuer", "my role", PkiRequest.builder().build()),
                "/v1/pki_int/issuer/my%20issuer/issue/my%20role"
            ),
            Arguments.of(
                "pki() with custom mount, revoke",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.pki("pki_int").revokeBySerial("01:02"),
                "/v1/pki_int/revoke"
            ),
            Arguments.of(
                "pki() with custom mount, CA certificate",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.pki("pki_int").readCaCert(),
                "/v1/pki_int/cert/ca"
            ),
            Arguments.of(
                "pki() with custom mount, issuer certificate",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.pki("pki_int").readIssuerCert("default"),
                "/v1/pki_int/issuer/default/json"
            ),
            Arguments.of(
                "appRole() with custom mount, lookup",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.appRole("approle-ci").lookup("my role"),
                "/v1/auth/approle-ci/role/my%20role"
            ),
            Arguments.of(
                "appRole() with custom mount, secret ID",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.appRole("approle-ci").createSecret("my role"),
                "/v1/auth/approle-ci/role/my%20role/secret-id"
            ),
            Arguments.of(
                "appRole() with custom mount, list roles",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.appRole("approle-ci").listRoles(),
                "/v1/auth/approle-ci/role?list=true"
            ),
            Arguments.of(
                "appRole() with default mount, list roles",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.appRole().listRoles(),
                "/v1/auth/approle/role?list=true"
            ),
            Arguments.of(
                "authAppRole() with default mount",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.authAppRole("role-id", "secret-id"),
                "/v1/auth/approle/login"
            ),
            Arguments.of(
                "authAppRole() with custom mount",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.authAppRole("team/approle", "role-id", null),
                "/v1/auth/team/approle/login"
            ),
            Arguments.of(
                "authJwt() with custom mount",
                (ThrowingConsumer<HTTPVaultConnector>) c -> c.authJwt("team/my jwt", "my-role", "my.jwt"),
                "/v1/auth/team/my%20jwt/login"
            )
        );
    }

    /**
     * Mount points must not be {@code null}, empty or consist of slashes only.
     */
    @ParameterizedTest(name = "\"{0}\"")
    @NullAndEmptySource
    @ValueSource(strings = {"/", "//"})
    void invalidMountTest(String mount, WireMockRuntimeInfo wireMock) throws URISyntaxException {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build()) {
            assertThrows(IllegalArgumentException.class, () -> connector.kv2(mount), "kv2() accepted invalid mount");
            assertThrows(IllegalArgumentException.class, () -> connector.transit(mount), "transit() accepted invalid mount");
            assertThrows(IllegalArgumentException.class, () -> connector.pki(mount), "pki() accepted invalid mount");
            assertThrows(IllegalArgumentException.class, () -> connector.appRole(mount), "appRole() accepted invalid mount");
            assertThrows(IllegalArgumentException.class, () -> connector.db(mount), "db() accepted invalid mount");
            assertThrows(IllegalArgumentException.class, () -> connector.authAppRole(mount, "role", "secret"), "authAppRole() accepted invalid mount");
            assertThrows(IllegalArgumentException.class, () -> connector.authJwt(mount, "role", "jwt"), "authJwt() accepted invalid mount");
        }
        verify(0, anyRequestedFor(anyUrl()));
    }

    /**
     * The HTTP client is created once and reused for subsequent requests, including retries.
     */
    @Test
    void clientReuseTest(WireMockRuntimeInfo wireMock) throws URISyntaxException {
        try (var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withNumberOfRetries(1).withTimeout(TIMEOUT).build()) {
            assertNull(getRequestHelperPrivate(connector, "client"), "Client should be created lazily");

            mockHttpResponse(200, "{}", "application/json");
            assertDoesNotThrow(() -> connector.sys().sealStatus(), "First request failed");
            Object client = getRequestHelperPrivate(connector, "client");
            assertNotNull(client, "Client not created on first request");

            assertDoesNotThrow(() -> connector.sys().sealStatus(), "Second request failed");
            assertSame(client, getRequestHelperPrivate(connector, "client"), "Client not reused");

            // Retry after 5xx error.
            resetAllRequests();
            mockFailOnceThenSucceed();
            assertDoesNotThrow(() -> connector.sys().sealStatus(), "Request with retry failed");
            verify(2, anyRequestedFor(anyUrl()));
            assertSame(client, getRequestHelperPrivate(connector, "client"), "Client not reused on retry");
        }
    }

    /**
     * Closing the connector releases the HTTP client, subsequent requests fail.
     */
    @Test
    void closeTest(WireMockRuntimeInfo wireMock) throws URISyntaxException {
        var connector = HTTPVaultConnector.builder(wireMock.getHttpBaseUrl()).withTimeout(TIMEOUT).build();
        mockHttpResponse(200, "{}", "application/json");
        assertDoesNotThrow(() -> connector.sys().sealStatus(), "Request failed");

        connector.close();
        assertNull(getRequestHelperPrivate(connector, "client"), "Client not released on close");
        ConnectionException e = assertThrows(
            ConnectionException.class,
            () -> connector.sys().sealStatus(),
            "Request on closed connector succeeded"
        );
        assertEquals("Connector has been closed", e.getMessage(), "Unexpected exception message");
        assertNull(getRequestHelperPrivate(connector, "client"), "Client recreated after close");

        assertDoesNotThrow(connector::close, "Closing twice failed");
    }

    private Object getRequestHelperPrivate(HTTPVaultConnector connector, String fieldName) {
        try {
            return getPrivate(getPrivate(connector, "request"), fieldName);
        } catch (NoSuchFieldException | IllegalAccessException e) {
            return null;
        }
    }

    private Object getPrivate(Object target, String fieldName) throws NoSuchFieldException, IllegalAccessException {
        Field field = target.getClass().getDeclaredField(fieldName);
        if (field.canAccess(target)) {
            return field.get(target);
        }
        field.setAccessible(true);
        Object value = field.get(target);
        field.setAccessible(false);
        return value;
    }


    /**
     * Mock a 500 response for the first request and a 200 response for all subsequent requests.
     */
    private void mockFailOnceThenSucceed() {
        stubFor(WireMock.any(anyUrl()).inScenario("retry").whenScenarioStateIs(Scenario.STARTED)
            .willReturn(aResponse().withStatus(500)).willSetStateTo("ok"));
        stubFor(WireMock.any(anyUrl()).inScenario("retry").whenScenarioStateIs("ok")
            .willReturn(aResponse().withStatus(200).withBody("{}").withHeader("Content-Type", "application/json")));
    }

    private void mockHttpResponse(int status, String body, String contentType) {
        mockHttpResponse(anyUrl(), status, body, contentType);
    }

    private void mockHttpResponse(String url, int status, String body, String contentType) {
        mockHttpResponse(urlEqualTo(url), status, body, contentType);
    }

    private void mockHttpResponse(UrlPattern urlPattern, int status, String body, String contentType) {
        stubFor(
            WireMock.any(urlPattern).willReturn(
                aResponse().withStatus(status).withBody(body).withHeader("Content-Type", contentType)
            )
        );
    }

    /**
     * Set the connector's authorization state without login request.
     */
    static void authorize(HTTPVaultConnector connector, String token) {
        try {
            Field field = HTTPVaultConnector.class.getDeclaredField("session");
            var ctor = field.getType().getDeclaredConstructor(String.class, long.class);
            ctor.setAccessible(true);
            field.setAccessible(true);
            field.set(connector, ctor.newInstance(token, 0L));
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Failed to set authorization state", e);
        }
    }
}
