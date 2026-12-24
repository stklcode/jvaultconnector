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

package de.stklcode.jvault.connector.it;

import de.stklcode.jvault.connector.exception.InvalidResponseException;
import de.stklcode.jvault.connector.model.AuthBackend;
import de.stklcode.jvault.connector.model.response.AuthResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Integration tests for HTTP Vault connector JWT authentication.
 * The auth method is not part of the test dataset, but configured at runtime with a generated key.
 */
@DisplayName("JWT Tests")
class HTTPVaultConnectorJwtIT extends HTTPVaultConnectorITBase {
    private static final String CUSTOM_MOUNT = "custom/jwt";
    private static final String ROLE = "jwt-role";
    private static final String DEFAULT_ROLE = "jwt-default-role";
    private static final String ISSUER = "jvaultconnector-it";
    private static final String AUDIENCE = "vault";

    private static final JsonMapper MAPPER = new JsonMapper();

    private static KeyPair keyPair;

    /**
     * Enable and configure JWT auth once, after Vault has been unsealed by the base class.
     */
    @BeforeEach
    void setUp() throws Exception {
        if (keyPair != null) {
            return;
        }

        KeyPair newKeyPair = generateKeyPair();
        String publicKey = "-----BEGIN PUBLIC KEY-----\n" +
            Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(newKeyPair.getPublic().getEncoded()) +
            "\n-----END PUBLIC KEY-----\n";

        for (String mount : List.of("jwt", CUSTOM_MOUNT)) {
            post("sys/auth/" + mount, Map.of("type", "jwt"));
            post("auth/" + mount + "/config", Map.of(
                "jwt_validation_pubkeys", List.of(publicKey),
                "bound_issuer", ISSUER,
                "default_role", DEFAULT_ROLE
            ));
            for (String role : List.of(ROLE, DEFAULT_ROLE)) {
                post("auth/" + mount + "/role/" + role, Map.of(
                    "role_type", "jwt",
                    "user_claim", "sub",
                    "bound_audiences", List.of(AUDIENCE),
                    "token_policies", List.of("user")
                ));
            }
        }
        keyPair = newKeyPair;
    }

    @Test
    @DisplayName("Authenticate with JWT")
    void authJwtTest() throws Exception {
        String jwt = createJwt(keyPair.getPrivate());

        AuthResponse res = assertDoesNotThrow(() -> connector.authJwt(ROLE, jwt), "Failed to authenticate using JWT");
        assertTrue(connector.isAuthorized(), "Authorization flag not set after JWT login");
        assertEquals(ROLE, res.auth().metadata().get("role"), "Unexpected role");
        assertTrue(res.auth().tokenPolicies().contains("user"), "Role policy not assigned");

        // The connector must use the new token, access is granted by the role's policy.
        assertDoesNotThrow(() -> connector.read("secret/userstore/foo"), "Secret not readable after JWT login");
    }

    @Test
    @DisplayName("Authenticate with JWT and default role")
    void authJwtDefaultRoleTest() throws Exception {
        String jwt = createJwt(keyPair.getPrivate());

        AuthResponse res = assertDoesNotThrow(() -> connector.authJwt(null, jwt), "Failed to authenticate without role");
        assertTrue(connector.isAuthorized(), "Authorization flag not set after JWT login");
        assertEquals(DEFAULT_ROLE, res.auth().metadata().get("role"), "Default role not used");
    }

    @Test
    @DisplayName("Authenticate with JWT at custom mount point")
    void authJwtCustomMountTest() throws Exception {
        String jwt = createJwt(keyPair.getPrivate());

        assertDoesNotThrow(() -> connector.authJwt(CUSTOM_MOUNT, ROLE, jwt), "Failed to authenticate at custom mount");
        assertTrue(connector.isAuthorized(), "Authorization flag not set after JWT login");
    }

    @Test
    @DisplayName("Reject invalid JWT logins")
    void authJwtInvalidTest() throws Exception {
        // Valid token, but unknown role.
        String jwt = createJwt(keyPair.getPrivate());
        String invalidRole = "unknown-role";
        InvalidResponseException e = assertThrows(
            InvalidResponseException.class,
            () -> connector.authJwt(invalidRole, jwt),
            "Successfully logged in with unknown role"
        );
        assertEquals(400, e.getStatusCode(), "Unexpected status code for unknown role");
        assertFalse(connector.isAuthorized(), "Connector authorized with unknown role");
        // Assert that the exception does not reveal role or token.
        assertFalse(stackTrace(e).contains(invalidRole));
        assertFalse(stackTrace(e).contains(jwt));

        // Token signed with a different key.
        String forgedJwt = createJwt(generateKeyPair().getPrivate());
        e = assertThrows(
            InvalidResponseException.class,
            () -> connector.authJwt(ROLE, forgedJwt),
            "Successfully logged in with invalid signature"
        );
        assertEquals(400, e.getStatusCode(), "Unexpected status code for invalid signature");
        assertFalse(connector.isAuthorized(), "Connector authorized with invalid signature");
        assertFalse(stackTrace(e).contains(forgedJwt));
    }

    @Test
    @DisplayName("List JWT auth backend")
    void authBackendTest() {
        authRoot();
        List<AuthBackend> backends = assertDoesNotThrow(() -> connector.sys().getAuthBackends());
        assertTrue(backends.contains(AuthBackend.JWT), "JWT auth backend not listed");
    }

    /**
     * Send a POST request with root token.
     * Plain HTTP client instead of {@code connector.write()}, because Vault 1.3 responds with status 200 and a body
     * on role creation, where later versions respond with 204.
     *
     * @param path    API path
     * @param payload Request payload
     */
    private static void post(String path, Map<String, Object> payload) throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
            .uri(URI.create("http://" + vaultConfig.getHost() + ":" + vaultConfig.getPort() + "/v1/" + path))
            .header("X-Vault-Token", TOKEN_ROOT)
            .POST(HttpRequest.BodyPublishers.ofString(MAPPER.writeValueAsString(payload)))
            .build();
        HttpResponse<String> response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(2, response.statusCode() / 100, () -> "Setup request to " + path + " failed: " + response.body());
    }

    private static KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    /**
     * Create a JWT, valid for 5 minutes.
     *
     * @param key Private key to sign the token
     * @return Signed token
     */
    private static String createJwt(PrivateKey key) throws GeneralSecurityException {
        long now = Instant.now().getEpochSecond();
        String content = base64Url(MAPPER.writeValueAsBytes(Map.of("alg", "RS256", "typ", "JWT"))) + "." +
            base64Url(MAPPER.writeValueAsBytes(Map.of(
                "iss", ISSUER,
                "sub", "test-user",
                "aud", AUDIENCE,
                "iat", now,
                "exp", now + 300
            )));

        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key);
        signature.update(content.getBytes(UTF_8));
        return content + "." + base64Url(signature.sign());
    }

    private static String base64Url(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }
}
