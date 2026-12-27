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

import de.stklcode.jvault.connector.exception.AuthorizationRequiredException;
import de.stklcode.jvault.connector.exception.InvalidRequestException;
import de.stklcode.jvault.connector.exception.InvalidResponseException;
import de.stklcode.jvault.connector.exception.VaultConnectorException;
import de.stklcode.jvault.connector.internal.RequestHelper;
import de.stklcode.jvault.connector.model.*;
import de.stklcode.jvault.connector.model.response.*;
import de.stklcode.jvault.connector.model.response.embedded.AuthMethod;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static de.stklcode.jvault.connector.internal.RequestHelper.encode;
import static de.stklcode.jvault.connector.internal.RequestHelper.encodePath;
import static de.stklcode.jvault.connector.internal.VaultApiPath.*;
import static java.util.Collections.emptyMap;
import static java.util.Collections.singletonMap;

/**
 * Vault Connector implementation using Vault's HTTP API.
 * <p>
 * The connector is thread-safe and intended to be shared. The authorization state (token and expiration) is
 * replaced atomically, so concurrent requests always use a consistent state.
 *
 * @author Stefan Kalscheuer
 * @since 0.1
 */
public class HTTPVaultConnector implements VaultConnector {
    private final RequestHelper request;

    private volatile Session session = Session.NONE;    // Current authorization state.

    /**
     * Create connector using a {@link HTTPVaultConnectorBuilder}.
     *
     * @param builder The builder.
     */
    HTTPVaultConnector(final HTTPVaultConnectorBuilder builder) {
        this.request = new RequestHelper(
            ((builder.isWithTLS()) ? "https" : "http") + "://" +
                builder.getHost() +
                ((builder.getPort() != null) ? ":" + builder.getPort() : "") +
                builder.getPrefix(),
            builder.getNumberOfRetries(),
            builder.getTimeout(),
            builder.getConnectTimeout(),
            builder.getTlsVersion(),
            builder.getTrustedCA()
        );
    }

    /**
     * Get a new builder for a connector.
     *
     * @return Builder instance.
     * @since 0.9.5
     */
    public static HTTPVaultConnectorBuilder builder() {
        return new HTTPVaultConnectorBuilder();
    }

    /**
     * Get a new builder for a connector.
     *
     * @param baseURL Base URL.
     * @return Builder instance.
     * @throws URISyntaxException Invalid URI syntax.
     * @since 1.0
     */
    public static HTTPVaultConnectorBuilder builder(String baseURL) throws URISyntaxException {
        return new HTTPVaultConnectorBuilder().withBaseURL(baseURL);
    }

    /**
     * Get a new builder for a connector.
     *
     * @param baseURL Base URL.
     * @return Builder instance.
     * @since 1.0
     */
    public static HTTPVaultConnectorBuilder builder(URI baseURL) {
        return new HTTPVaultConnectorBuilder().withBaseURL(baseURL);
    }

    @Override
    public final void resetAuth() {
        session = Session.NONE;
    }

    @Override
    public final boolean isAuthorized() {
        return session.isValid();
    }

    @Override
    public final TokenResponse authToken(final String token) throws VaultConnectorException {
        /* Verify token, keep previous state on failure */
        TokenResponse res = request.get(AUTH_TOKEN + TOKEN_LOOKUP_SELF, emptyMap(), token, TokenResponse.class);
        session = new Session(token, 0);

        return res;
    }

    @Override
    public final AuthResponse authUserPass(final String username, final String password)
        throws VaultConnectorException {
        final Map<String, String> payload = singletonMap("password", password);
        return queryAuth(AUTH_USERPASS_LOGIN + encode(username), payload);
    }

    @Override
    public final AuthResponse authAppRole(final String mount, final String roleID, final String secretID)
        throws VaultConnectorException {
        final Map<String, String> payload = mapOfStrings(
            "role_id", roleID,
            "secret_id", secretID
        );
        return queryAuth(AUTH_PREFIX + mountPath(mount) + APPROLE_LOGIN, payload);
    }

    @Override
    public final AuthResponse authJwt(final String mount, final String role, final String jwt)
        throws VaultConnectorException {
        final Map<String, String> payload = mapOfStrings(
            "role", role,
            "jwt", jwt
        );
        return queryAuth(AUTH_PREFIX + mountPath(mount) + JWT_LOGIN, payload);
    }

    /**
     * Query authorization request to given backend.
     *
     * @param path    The path to request
     * @param payload Payload (credentials)
     * @return The AuthResponse
     * @throws VaultConnectorException on errors
     */
    private AuthResponse queryAuth(final String path, final Map<String, String> payload)
        throws VaultConnectorException {
        /* Issue request and parse response */
        AuthResponse auth = request.post(path, payload, currentToken(), AuthResponse.class);
        /* verify response */
        if (auth.auth() == null || auth.auth().clientToken() == null) {
            throw new InvalidResponseException("Response does not contain authentication data");
        }
        Integer leaseDuration = auth.auth().leaseDuration();
        long expiry = 0;    // Token does not expire.
        if (leaseDuration != null && leaseDuration > 0) {
            expiry = System.currentTimeMillis() + leaseDuration * 1000L;
        }
        session = new Session(auth.auth().clientToken(), expiry);

        return auth;
    }

    @Override
    public final SecretResponse read(final String key) throws VaultConnectorException {
        requireAuth();
        /* Issue request and parse secret response */
        return request.get(encodePath(key), emptyMap(), currentToken(), PlainSecretResponse.class);
    }

    @Override
    public final List<String> list(final String path) throws VaultConnectorException {
        requireAuth();

        SecretListResponse secrets = request.get(encodePath(path) + "/?list=true", emptyMap(), currentToken(), SecretListResponse.class);

        return secrets.keys();
    }

    @Override
    public final void write(final String key, final Map<String, Object> data, final Map<String, Object> options)
        throws VaultConnectorException {
        requireAuth();

        if (key == null || key.isEmpty()) {
            throw new InvalidRequestException("Secret path must not be empty.");
        }

        // By default, data is directly passed as payload.
        Object payload = data;

        // If options are given, split payload in two parts.
        if (options != null) {
            payload = Map.of(
                "data", data,
                "options", options
            );
        }

        /* Issue request and expect code 204 with empty response */
        request.postWithoutResponse(encodePath(key), payload, currentToken());
    }

    @Override
    public final void delete(final String key) throws VaultConnectorException {
        requireAuth();

        /* Issue request and expect code 204 with empty response */
        request.deleteWithoutResponse(encodePath(key), currentToken());
    }

    @Override
    public final void revoke(final String leaseID) throws VaultConnectorException {
        requireAuth();

        /* Issue request and expect code 204 with empty response */
        request.putWithoutResponse(SYS_LEASES_REVOKE + encodePath(leaseID), emptyMap(), currentToken());
    }

    @Override
    public final SecretResponse renew(final String leaseID, final Integer increment) throws VaultConnectorException {
        requireAuth();

        Map<String, String> payload = mapOfStrings(
            "lease_id", leaseID,
            "increment", increment
        );

        /* Issue request and parse secret response */
        return request.put(SYS_LEASES_RENEW, payload, currentToken(), PlainSecretResponse.class);
    }

    @Override
    public KV2ClientImpl kv2(final String mount) {
        return new KV2ClientImpl(mount);
    }

    @Override
    public TokenClientImpl token() {
        return new TokenClientImpl();
    }

    @Override
    public AppRoleClientImpl appRole(final String mount) {
        return new AppRoleClientImpl(mount);
    }

    @Override
    public TransitClientImpl transit(final String mount) {
        return new TransitClientImpl(mount);
    }

    @Override
    public SysClientImpl sys() {
        return new SysClientImpl();
    }

    @Override
    public PkiClientImpl pki(final String mount) {
        return new PkiClientImpl(mount);
    }

    @Override
    public DbClientImpl db(final String mount) {
        return new DbClientImpl(mount);
    }

    /**
     * Close the connector.
     * <p>
     * Resets the authorization and releases the underlying HTTP client.
     * The connector cannot be used afterward, subsequent requests fail with a
     * {@link de.stklcode.jvault.connector.exception.ConnectionException}.
     *
     * @since 2.0.0 Releases the HTTP client, connector is unusable afterward
     */
    @Override
    public final void close() {
        session = Session.NONE;
        request.close();
    }

    /**
     * Get the token of the current authorization state.
     *
     * @return Current token, {@code null} if not authorized
     * @since 2.0.0
     */
    private String currentToken() {
        return session.token();
    }

    /**
     * Check for required authorization.
     *
     * @throws AuthorizationRequiredException Connector is not authorized.
     * @since 0.8 Bundled in method to reduce repetition.
     */
    private void requireAuth() throws AuthorizationRequiredException {
        if (!isAuthorized()) {
            throw new AuthorizationRequiredException();
        }
    }

    /**
     * Validate and encode a mount point.
     * Leading and trailing slashes are removed, each path segment is encoded.
     *
     * @param mount Mount point, e.g. {@code secret} or {@code team/kv}.
     * @return Encoded mount path without leading or trailing slash.
     * @throws IllegalArgumentException if the mount point is {@code null} or empty
     * @since 2.0.0
     */
    private static String mountPath(final String mount) {
        if (mount == null) {
            throw new IllegalArgumentException("Mount point must not be null");
        }
        int start = 0;
        int end = mount.length();
        while (start < end && mount.charAt(start) == '/') {
            start++;
        }
        while (end > start && mount.charAt(end - 1) == '/') {
            end--;
        }
        if (start == end) {
            throw new IllegalArgumentException("Mount point must not be empty");
        }
        return encodePath(mount.substring(start, end));
    }

    /**
     * Generate a map of non-null {@link String} keys and values
     *
     * @param keyValues Key-value tuples as vararg.
     * @return The map of non-null keys and values.
     */
    private static Map<String, String> mapOfStrings(Object... keyValues) {
        Map<String, String> map = new HashMap<>(keyValues.length / 2, 1);
        for (int i = 0; i < keyValues.length - 1; i = i + 2) {
            Object key = keyValues[i];
            Object val = keyValues[i + 1];
            if (key instanceof String keyStr && val != null) {
                map.put(keyStr, val.toString());
            }
        }

        return map;
    }

    /**
     * Generate a map of non-null {@link String} keys and {@link Object} values
     *
     * @param keyValues Key-value tuples as vararg.
     * @return The map of non-null keys and values.
     */
    private static Map<String, Object> mapOf(Object... keyValues) {
        Map<String, Object> map = new HashMap<>(keyValues.length / 2, 1);
        for (int i = 0; i < keyValues.length - 1; i = i + 2) {
            Object key = keyValues[i];
            Object val = keyValues[i + 1];
            if (key instanceof String keyStr && val != null) {
                map.put(keyStr, val);
            }
        }

        return map;
    }

    /**
     * Sub-client for KV v2 methods.
     */
    public class KV2ClientImpl implements KV2Client {
        private final String mount;

        /**
         * @param mount Mount point
         */
        private KV2ClientImpl(final String mount) {
            this.mount = mountPath(mount);
        }

        @Override
        public final SecretResponse readVersion(final String key, final Integer version)
            throws VaultConnectorException {
            requireAuth();
            /* Request HTTP response and parse secret metadata */
            Map<String, String> args = mapOfStrings("version", version);

            return request.get(kv2Path(SECRET_DATA, key), args, currentToken(), MetaSecretResponse.class);
        }

        @Override
        public final MetadataResponse readMetadata(final String key)
            throws VaultConnectorException {
            requireAuth();

            /* Request HTTP response and parse secret metadata */
            return request.get(kv2Path(SECRET_METADATA, key), emptyMap(), currentToken(), MetadataResponse.class);
        }

        @Override
        public void updateMetadata(final String key,
                                   final Integer maxVersions,
                                   final boolean casRequired) throws VaultConnectorException {
            requireAuth();

            Map<String, Object> payload = mapOf(
                "max_versions", maxVersions,
                "cas_required", casRequired
            );

            request.postWithoutResponse(kv2Path(SECRET_METADATA, key), payload, currentToken());
        }

        @Override
        public final SecretVersionResponse writeData(final String key,
                                                     final Map<String, Object> data,
                                                     final Integer cas) throws VaultConnectorException {
            requireAuth();

            if (key == null || key.isEmpty()) {
                throw new InvalidRequestException("Secret path must not be empty.");
            }

            // Add CAS value to options map if present.
            Map<String, Object> options = mapOf("cas", cas);

            /* Issue request and parse metadata response */
            return request.post(
                kv2Path(SECRET_DATA, key),
                Map.of(
                    "data", data,
                    "options", options
                ),
                currentToken(),
                SecretVersionResponse.class
            );
        }

        @Override
        public final void deleteLatestVersion(final String key) throws VaultConnectorException {
            requireAuth();
            request.deleteWithoutResponse(kv2Path(SECRET_DATA, key), currentToken());
        }

        @Override
        public final void deleteAllVersions(final String key) throws VaultConnectorException {
            requireAuth();
            request.deleteWithoutResponse(kv2Path(SECRET_METADATA, key), currentToken());
        }

        @Override
        public final void deleteVersions(final String key, final int... versions)
            throws VaultConnectorException {
            handleSecretVersions(SECRET_DELETE, key, versions);
        }

        @Override
        public final void undeleteVersions(final String key, final int... versions)
            throws VaultConnectorException {
            handleSecretVersions(SECRET_UNDELETE, key, versions);
        }

        @Override
        public final void destroyVersions(final String key, final int... versions)
            throws VaultConnectorException {
            handleSecretVersions(SECRET_DESTROY, key, versions);
        }

        /**
         * Common method to bundle secret version operations.
         *
         * @param pathPart Path part to query.
         * @param key      Secret key.
         * @param versions Versions to handle.
         * @throws VaultConnectorException on error
         * @since 0.8
         */
        private void handleSecretVersions(final String pathPart,
                                          final String key,
                                          final int... versions) throws VaultConnectorException {
            requireAuth();

            /* Request HTTP response and expect empty result */
            Map<String, Object> payload = singletonMap("versions", versions);

            /* Issue request and expect code 204 with empty response */
            request.postWithoutResponse(kv2Path(pathPart, key), payload, currentToken());
        }

        /**
         * Build the request path for a KV v2 operation.
         * The key may consist of multiple segments, e.g. {@code path/to/secret}.
         * Each segment is encoded, the separating slashes are preserved.
         *
         * @param pathPart Operation path part, e.g. {@code /data/}.
         * @param key      Secret key.
         * @return Encoded request path
         * @since 2.0.0
         */
        private String kv2Path(final String pathPart, final String key) {
            return mount + pathPart + encodePath(key);
        }
    }

    /**
     * Sub-client for token methods.
     */
    public class TokenClientImpl implements TokenClient {

        @Override
        public final AuthResponse create(final Token token, final boolean orphan) throws VaultConnectorException {
            if (orphan) {
                return createInternal(token, AUTH_TOKEN + TOKEN_CREATE_ORPHAN);
            } else {
                return createInternal(token, AUTH_TOKEN + TOKEN_CREATE);
            }
        }

        @Override
        public final AuthResponse create(final Token token, final String role) throws VaultConnectorException {
            if (role == null || role.isEmpty()) {
                throw new InvalidRequestException("No role name specified.");
            }
            return createInternal(token, AUTH_TOKEN + TOKEN_CREATE + "/" + encode(role));
        }

        /**
         * Create token.
         * Centralized method to handle different token creation requests.
         *
         * @param token the token
         * @param path  request path
         * @return the response
         * @throws VaultConnectorException on error
         */
        private AuthResponse createInternal(final Token token, final String path) throws VaultConnectorException {
            requireAuth();

            if (token == null) {
                throw new InvalidRequestException("Token must be provided.");
            }

            return request.post(path, token, currentToken(), AuthResponse.class);
        }

        @Override
        public final TokenResponse lookup(final String token) throws VaultConnectorException {
            requireAuth();

            /* Request HTTP response and parse Secret */
            return request.get(
                AUTH_TOKEN + TOKEN_LOOKUP,
                singletonMap("token", token),
                currentToken(),
                TokenResponse.class
            );
        }

        @Override
        public boolean createOrUpdateRole(final String name, final TokenRole role) throws VaultConnectorException {
            requireAuth();

            if (name == null) {
                throw new InvalidRequestException("Role name must be provided.");
            } else if (role == null) {
                throw new InvalidRequestException("Role must be provided.");
            }

            // Issue request and expect code 204 with empty response.
            request.postWithoutResponse(AUTH_TOKEN + TOKEN_ROLES + "/" + encode(name), role, currentToken());

            return true;
        }

        @Override
        public TokenRoleResponse readRole(final String name) throws VaultConnectorException {
            requireAuth();

            // Request HTTP response and parse response.
            return request.get(AUTH_TOKEN + TOKEN_ROLES + "/" + encode(name), emptyMap(), currentToken(), TokenRoleResponse.class);
        }

        @Override
        public List<String> listRoles() throws VaultConnectorException {
            requireAuth();

            return list(AUTH_TOKEN + TOKEN_ROLES);
        }

        @Override
        public boolean deleteRole(final String name) throws VaultConnectorException {
            requireAuth();

            if (name == null) {
                throw new InvalidRequestException("Role name must be provided.");
            }

            // Issue request and expect code 204 with empty response.
            request.deleteWithoutResponse(AUTH_TOKEN + TOKEN_ROLES + "/" + encode(name), currentToken());

            return true;
        }
    }

    /**
     * Sub-client for AppRole methods.
     */
    public class AppRoleClientImpl implements AppRoleClient {
        private final String rolePath;

        /**
         * @param mount Mount point
         */
        private AppRoleClientImpl(final String mount) {
            this.rolePath = AUTH_PREFIX + mountPath(mount) + APPROLE_ROLE;
        }

        @Override
        public final boolean create(final AppRole role) throws VaultConnectorException {
            requireAuth();

            /* Issue request and expect code 204 with empty response */
            request.postWithoutResponse(rolePath + "/" + encode(role.name()), role, currentToken());

            /* Set custom ID if provided */
            return !(role.id() != null && !role.id().isEmpty()) || setRoleID(role.name(), role.id());
        }

        @Override
        public final AppRoleResponse lookup(final String roleName) throws VaultConnectorException {
            requireAuth();
            /* Request HTTP response and parse Secret */
            return request.get(
                rolePath + "/" + encode(roleName),
                emptyMap(),
                currentToken(),
                AppRoleResponse.class
            );
        }

        @Override
        public final boolean delete(final String roleName) throws VaultConnectorException {
            requireAuth();

            /* Issue request and expect code 204 with empty response */
            request.deleteWithoutResponse(rolePath + "/" + encode(roleName), currentToken());

            return true;
        }

        @Override
        public final String getRoleID(final String roleName) throws VaultConnectorException {
            requireAuth();
            /* Issue request, parse response and extract Role ID */
            return request.get(
                rolePath + "/" + encode(roleName) + "/role-id",
                emptyMap(),
                currentToken(),
                RawDataResponse.class
            ).data().get("role_id").toString();
        }

        @Override
        public final boolean setRoleID(final String roleName, final String roleID) throws VaultConnectorException {
            requireAuth();

            /* Issue request and expect code 204 with empty response */
            request.postWithoutResponse(
                rolePath + "/" + encode(roleName) + "/role-id",
                singletonMap("role_id", roleID),
                currentToken()
            );

            return true;
        }

        @Override
        public final AppRoleSecretResponse createSecret(final String roleName, final AppRoleSecret secret)
            throws VaultConnectorException {
            requireAuth();

            if (secret.id() != null && !secret.id().isEmpty()) {
                return request.post(
                    rolePath + "/" + encode(roleName) + "/custom-secret-id",
                    secret,
                    currentToken(),
                    AppRoleSecretResponse.class
                );
            } else {
                return request.post(
                    rolePath + "/" + encode(roleName) + "/secret-id",
                    secret,
                    currentToken(),
                    AppRoleSecretResponse.class
                );
            }
        }

        @Override
        public final AppRoleSecretResponse lookupSecret(final String roleName, final String secretID)
            throws VaultConnectorException {
            requireAuth();

            /* Issue request and parse secret response */
            return request.post(
                rolePath + "/" + encode(roleName) + "/secret-id/lookup",
                new AppRoleSecret(secretID),
                currentToken(),
                AppRoleSecretResponse.class
            );
        }

        @Override
        public final boolean destroySecret(final String roleName, final String secretID)
            throws VaultConnectorException {
            requireAuth();

            /* Issue request and expect code 204 with empty response */
            request.postWithoutResponse(
                rolePath + "/" + encode(roleName) + "/secret-id/destroy",
                new AppRoleSecret(secretID),
                currentToken());

            return true;
        }

        @Override
        public final List<String> listRoles() throws VaultConnectorException {
            requireAuth();

            SecretListResponse secrets = request.get(
                rolePath + "?list=true",
                emptyMap(),
                currentToken(),
                SecretListResponse.class
            );

            return secrets.keys();
        }

        @Override
        public final List<String> listSecrets(final String roleName) throws VaultConnectorException {
            requireAuth();

            SecretListResponse secrets = request.get(
                rolePath + "/" + encode(roleName) + "/secret-id?list=true",
                emptyMap(),
                currentToken(),
                SecretListResponse.class
            );

            return secrets.keys();
        }
    }

    /**
     * Sub-client for transit methods.
     */
    public class TransitClientImpl implements TransitClient {
        private final String mount;

        /**
         * @param mount Mount point
         */
        private TransitClientImpl(final String mount) {
            this.mount = mountPath(mount);
        }

        @Override
        public final TransitResponse encrypt(final String keyName, final String plaintext)
            throws VaultConnectorException {
            requireAuth();

            Map<String, Object> payload = mapOf(
                "plaintext", plaintext
            );

            return request.post(mount + TRANSIT_ENCRYPT + encode(keyName), payload, currentToken(), TransitResponse.class);
        }

        @Override
        public final TransitResponse decrypt(final String keyName, final String ciphertext)
            throws VaultConnectorException {
            requireAuth();

            Map<String, Object> payload = mapOf(
                "ciphertext", ciphertext
            );

            return request.post(mount + TRANSIT_DECRYPT + encode(keyName), payload, currentToken(), TransitResponse.class);
        }

        @Override
        public final TransitResponse hash(final String algorithm, final String input, final String format)
            throws VaultConnectorException {
            if (format != null && !"hex".equals(format) && !"base64".equals(format)) {
                throw new IllegalArgumentException("Unsupported format " + format);
            }

            requireAuth();

            Map<String, Object> payload = mapOf(
                "input", input,
                "format", format
            );

            return request.post(mount + TRANSIT_HASH + encode(algorithm), payload, currentToken(), TransitResponse.class);
        }
    }

    /**
     * Sub-client for system methods.
     */
    public class SysClientImpl implements SysClient {

        @Override
        public final SealResponse sealStatus() throws VaultConnectorException {
            return request.get(SYS_SEAL_STATUS, emptyMap(), currentToken(), SealResponse.class);
        }

        @Override
        public final void seal() throws VaultConnectorException {
            request.put(SYS_SEAL, emptyMap(), currentToken());
        }

        @Override
        public final SealResponse unseal(final String key, final Boolean reset) throws VaultConnectorException {
            Map<String, String> param = mapOfStrings(
                "key", key,
                "reset", reset
            );

            return request.put(SYS_UNSEAL, param, currentToken(), SealResponse.class);
        }

        @Override
        public HealthResponse getHealth() throws VaultConnectorException {

            return request.get(
                SYS_HEALTH,
                // Force status code to be 200, so we don't need to modify the request sequence.
                Map.of(
                    "standbycode", "200",   // Default: 429.
                    "sealedcode", "200",    // Default: 503.
                    "uninitcode", "200"     // Default: 501.
                ),
                currentToken(),
                HealthResponse.class
            );
        }

        @Override
        public final List<AuthBackend> getAuthBackends() throws VaultConnectorException {
            /* Issue request and parse response */
            AuthMethodsResponse amr = request.get(SYS_AUTH, emptyMap(), currentToken(), AuthMethodsResponse.class);

            return amr.supportedMethods().values().stream().map(AuthMethod::type).toList();
        }
    }

    /**
     * Sub-client for PKI methods.
     */
    public class PkiClientImpl implements PkiClient {
        private final String mount;

        /**
         * @param mount Mount point
         */
        private PkiClientImpl(final String mount) {
            this.mount = mountPath(mount);
        }

        @Override
        public PkiResponse generateCertificateAndKey(final String name, final PkiRequest pkiRequest) throws VaultConnectorException {
            requireAuth();
            return request.post(mount + PKI_ISSUE + encode(name), pkiRequest, currentToken(), PkiResponse.class);
        }

        @Override
        public PkiResponse generateCertificateAndKey(final String issuer, final String name, final PkiRequest pkiRequest) throws VaultConnectorException {
            requireAuth();
            return request.post(mount + PKI_ISSUER_ISSUE.formatted(encode(issuer), encode(name)), pkiRequest, currentToken(), PkiResponse.class);
        }

        @Override
        public PkiRevocationResponse revokeBySerial(String serial) throws VaultConnectorException {
            requireAuth();
            return request.post(mount + PKI_REVOKE, Map.of("serial_number", serial), currentToken(), PkiRevocationResponse.class);
        }

        @Override
        public PkiRevocationResponse revokeCertificate(String certificate) throws VaultConnectorException {
            requireAuth();
            return request.post(mount + PKI_REVOKE, Map.of("certificate", certificate), currentToken(), PkiRevocationResponse.class);
        }

        @Override
        public PkiCaResponse readCaCert() throws VaultConnectorException {
            // CA and issuer certificates are public, Vault serves them without authentication.
            return request.get(mount + PKI_CA_CERT, emptyMap(), currentToken(), PkiCaResponse.class);
        }

        @Override
        public PkiCaResponse readIssuerCert(String issuer) throws VaultConnectorException {
            return request.get(mount + PKI_ISSUER_CERT.formatted(encode(issuer)), emptyMap(), currentToken(), PkiCaResponse.class);
        }
    }

    /**
     * Sub-client for DB methods.
     */
    public class DbClientImpl implements DbClient {
        private final String mount;

        /**
         * @param mount Mount point
         */
        private DbClientImpl(final String mount) {
            this.mount = mountPath(mount);
        }

        @Override
        public CredentialsResponse readCredentials(final String role) throws VaultConnectorException {
            requireAuth();

            return request.get(mount + DB_CREDS + encode(role), emptyMap(), currentToken(), CredentialsResponse.class);
        }

    }

    /**
     * Immutable authorization state.
     * The connector replaces the instance as a whole, so token and expiration always match.
     *
     * @param token  Vault token, {@code null} if not authorized.
     * @param expiry Expiration time in milliseconds since epoch, {@code 0} if the token does not expire.
     * @since 2.0.0
     */
    private record Session(String token, long expiry) {
        private static final Session NONE = new Session(null, 0);

        /**
         * @return {@code true} if a token is present and not expired
         */
        boolean isValid() {
            return token != null && (expiry == 0 || expiry >= System.currentTimeMillis());
        }

        @Override
        public String toString() {
            return "Session[token=" + (token == null ? "null" : "***") + ", expiry=" + expiry + "]";
        }
    }
}
