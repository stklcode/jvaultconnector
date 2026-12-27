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

import de.stklcode.jvault.connector.exception.ConnectionException;
import de.stklcode.jvault.connector.exception.TlsException;
import de.stklcode.jvault.connector.exception.VaultConnectorException;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Vault Connector Builder implementation for HTTP Vault connectors.
 *
 * @author Stefan Kalscheuer
 * @since 0.8.0
 * @since 0.9.5 Package {@link de.stklcode.jvault.connector}
 */
public final class HTTPVaultConnectorBuilder {
    private static final String ENV_VAULT_ADDR = "VAULT_ADDR";
    private static final String ENV_VAULT_CACERT = "VAULT_CACERT";
    private static final String ENV_VAULT_TOKEN = "VAULT_TOKEN";
    private static final String ENV_VAULT_MAX_RETRIES = "VAULT_MAX_RETRIES";
    private static final String ENV_VAULT_CLIENT_TIMEOUT = "VAULT_CLIENT_TIMEOUT";
    private static final Pattern GO_DURATION_PART = Pattern.compile("(\\d+(?:\\.\\d*)?|\\.\\d+)(ns|us|µs|μs|ms|s|m|h)");

    public static final String DEFAULT_HOST = "127.0.0.1";
    public static final Integer DEFAULT_PORT = 8200;
    public static final boolean DEFAULT_TLS = true;
    public static final String DEFAULT_TLS_VERSION = "TLS";
    public static final String DEFAULT_PREFIX = "/v1/";
    public static final int DEFAULT_NUMBER_OF_RETRIES = 0;
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(60);

    private String host;
    private Integer port;
    private boolean tls;
    private String tlsVersion;
    private String prefix;
    private X509Certificate trustedCA;
    private int numberOfRetries;
    private Duration timeout;
    private Duration connectTimeout;    // null = same as timeout
    private String token;

    /**
     * Default empty constructor.
     * Initializes factory with default values.
     */
    HTTPVaultConnectorBuilder() {
        host = DEFAULT_HOST;
        port = DEFAULT_PORT;
        tls = DEFAULT_TLS;
        tlsVersion = DEFAULT_TLS_VERSION;
        prefix = DEFAULT_PREFIX;
        numberOfRetries = DEFAULT_NUMBER_OF_RETRIES;
        timeout = DEFAULT_TIMEOUT;
    }

    /**
     * Set base URL, e.g. "protocol://host:port".
     * <p>
     * See {@link #withBaseURL(URI)} for the handling of a path in the URL.
     *
     * @param baseURL Base URL
     * @return self
     * @throws URISyntaxException Invalid URI syntax.
     * @since 1.0
     */
    public HTTPVaultConnectorBuilder withBaseURL(final String baseURL) throws URISyntaxException {
        return withBaseURL(new URI(baseURL));
    }

    /**
     * Set base URL, e.g. "protocol://host:port".
     * <p>
     * Like the Vault CLI does for {@code VAULT_ADDR}, a path in the URL is treated as base path (e.g. of a reverse
     * proxy) and the API version {@code /v1/} is appended, i.e. {@code https://example.com/vault} results in the
     * prefix {@code /vault/v1/}. For compatibility, a path that already ends with {@code /v1} is used as is.
     * Use {@link #withPrefix(String)} afterward to set an arbitrary prefix.
     *
     * @param baseURL Base URL
     * @return self
     * @since 1.0
     */
    public HTTPVaultConnectorBuilder withBaseURL(final URI baseURL) {
        return withTLS(!("http".equalsIgnoreCase(baseURL.getScheme())))
            .withHost(baseURL.getHost())
            .withPort(baseURL.getPort())
            .withPrefix(apiPrefix(baseURL.getRawPath()));
    }

    /**
     * Derive the API prefix from the path of a base URL.
     *
     * @param path URL path, may be {@code null} or empty
     * @return API prefix with leading and trailing slash, e.g. {@code /v1/} or {@code /vault/v1/}
     */
    private static String apiPrefix(final String path) {
        String base = path == null ? "" : path;
        int end = base.length();
        while (end > 0 && base.charAt(end - 1) == '/') {
            end--;
        }
        base = base.substring(0, end);

        if (base.endsWith("/v1")) {
            return base + "/";
        }
        return base + DEFAULT_PREFIX;
    }

    /**
     * Set hostname (default: 127.0.0.1).
     *
     * @param host Hostname or IP address
     * @return self
     */
    public HTTPVaultConnectorBuilder withHost(final String host) {
        this.host = host;
        return this;
    }

    /**
     * Get hostname.
     *
     * @return Hostname or IP address
     */
    String getHost() {
        return this.host;
    }

    /**
     * Set port (default: 8200).
     * A value of {@code null} or {@code -1} indicates that no port is specified, i.e. the protocol default is used.
     * Otherwise, a valid port number between 1 and 65535 is expected.
     *
     * @param port Vault TCP port
     * @return self
     */
    public HTTPVaultConnectorBuilder withPort(final Integer port) {
        if (port == null || port < 0) {
            this.port = null;
        } else if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port number " + port + " out of range");
        } else {
            this.port = port;
        }
        return this;
    }

    /**
     * Set port..
     *
     * @return Vault TCP port
     */
    Integer getPort() {
        return this.port;
    }

    /**
     * Set TLS usage (default: TRUE).
     *
     * @param useTLS use TLS or not
     * @return self
     */
    public HTTPVaultConnectorBuilder withTLS(final boolean useTLS) {
        this.tls = useTLS;
        return this;
    }

    /**
     * Get TLS usage flag.
     *
     * @return use TLS or not
     */
    boolean isWithTLS() {
        return this.tls;
    }

    /**
     * Get TLS version.
     *
     * @return TLS version.
     */
    String getTlsVersion() {
        return this.tlsVersion;
    }

    /**
     * Set TLS usage (default: TRUE).
     *
     * @param useTLS  Use TLS or not.
     * @param version Supported TLS version ({@code TLSv1.2}, {@code TLSv1.1}, {@code TLSv1.0}, {@code TLS}).
     * @return self
     * @since 0.8 Added version parameter (#22).
     */
    public HTTPVaultConnectorBuilder withTLS(final boolean useTLS, final String version) {
        this.tls = useTLS;
        this.tlsVersion = version;
        return this;
    }

    /**
     * Convenience Method for TLS usage (enabled by default).
     *
     * @param version Supported TLS version ({@code TLSv1.2}, {@code TLSv1.1}, {@code TLSv1.0}, {@code TLS}).
     * @return self
     * @since 0.8 Added version parameter (#22).
     */
    public HTTPVaultConnectorBuilder withTLS(final String version) {
        return withTLS(true, version);
    }

    /**
     * Convenience Method for TLS usage (enabled by default).
     *
     * @return self
     */
    public HTTPVaultConnectorBuilder withTLS() {
        return withTLS(true);
    }

    /**
     * Convenience Method for NOT using TLS.
     *
     * @return self
     */
    public HTTPVaultConnectorBuilder withoutTLS() {
        return withTLS(false);
    }

    /**
     * Set API prefix. Default is "/v1/" and changes should not be necessary for current state of development.
     * <p>
     * The prefix is used as is, i.e. it must contain the API version.
     *
     * @param prefix Vault API prefix (default: "/v1/")
     * @return self
     */
    public HTTPVaultConnectorBuilder withPrefix(final String prefix) {
        this.prefix = prefix;
        return this;
    }

    /**
     * Get API prefix.
     *
     * @return Vault API prefix.
     */
    String getPrefix() {
        return this.prefix;
    }

    /**
     * Add a trusted CA certificate for HTTPS connections.
     *
     * @param cert path to certificate file
     * @return self
     * @throws VaultConnectorException on error
     * @since 0.4.0
     */
    public HTTPVaultConnectorBuilder withTrustedCA(final Path cert) throws VaultConnectorException {
        if (cert != null) {
            return withTrustedCA(certificateFromFile(cert));
        } else {
            this.trustedCA = null;
        }
        return this;
    }

    /**
     * Add a trusted CA certificate for HTTPS connections.
     *
     * @param cert path to certificate file
     * @return self
     * @since 0.8.0
     */
    public HTTPVaultConnectorBuilder withTrustedCA(final X509Certificate cert) {
        this.trustedCA = cert;
        return this;
    }

    /**
     * Get the trusted CA certificate for HTTPS connections.
     *
     * @return path to certificate file, if specified.
     */
    X509Certificate getTrustedCA() {
        return this.trustedCA;
    }

    /**
     * Set token for automatic authentication, using {@link #buildAndAuth()}.
     *
     * @param token Vault token
     * @return self
     * @since 0.6.0
     */
    public HTTPVaultConnectorBuilder withToken(final String token) {
        this.token = token;
        return this;
    }

    /**
     * Build connector based on the {@code VAULT_ADDR} and {@code VAULT_CACERT} (optional) environment variables.
     * <p>
     * Further optional environment variables: {@code VAULT_TOKEN}, {@code VAULT_MAX_RETRIES} and
     * {@code VAULT_CLIENT_TIMEOUT}. The latter follows the Vault CLI semantics: plain number of seconds (e.g. {@code 30})
     * or a Go-style duration (e.g. {@code 1m30s}, {@code 500ms}). A value of {@code 0} disables the timeout.
     * Malformed values are ignored.
     *
     * @return self
     * @throws VaultConnectorException if Vault address from environment variables is malformed
     * @since 0.6.0
     */
    public HTTPVaultConnectorBuilder fromEnv() throws VaultConnectorException {
        /* Parse URL from environment variable */
        if (System.getenv(ENV_VAULT_ADDR) != null && !System.getenv(ENV_VAULT_ADDR).isBlank()) {
            try {
                withBaseURL(System.getenv(ENV_VAULT_ADDR));
            } catch (URISyntaxException e) {
                throw new ConnectionException("URL provided in environment variable malformed", e);
            }
        }

        /* Read number of retries */
        if (System.getenv(ENV_VAULT_MAX_RETRIES) != null) {
            try {
                int envRetries = Integer.parseInt(System.getenv(ENV_VAULT_MAX_RETRIES).trim());
                if (envRetries >= 0) {
                    withNumberOfRetries(envRetries);
                }
            } catch (NumberFormatException ignored) {
                /* Ignore malformed values. */
            }
        }

        /* Read client timeout */
        String envTimeout = System.getenv(ENV_VAULT_CLIENT_TIMEOUT);
        if (envTimeout != null && !envTimeout.isBlank()) {
            Duration parsed = parseDuration(envTimeout.trim());
            if (parsed != null) {
                timeout = parsed.isZero() ? null : parsed;
            }
        }

        /* Read token */
        token = System.getenv(ENV_VAULT_TOKEN);

        /* Parse certificate, if set */
        if (System.getenv(ENV_VAULT_CACERT) != null && !System.getenv(ENV_VAULT_CACERT).isBlank()) {
            X509Certificate cert = certificateFromString(System.getenv(ENV_VAULT_CACERT));
            if (cert == null) {
                cert = certificateFromFile(Paths.get(System.getenv(ENV_VAULT_CACERT)));
            }
            return withTrustedCA(cert);
        }
        return this;
    }

    /**
     * Define the number of retries to attempt on transient errors.
     * <p>
     * Retried are connection errors and timeouts as well as responses with status code 412, 429 and 5xx except 501.
     * The connector waits between attempts with exponential backoff, or as requested by a {@code Retry-After}
     * header, at most 5 seconds. As the timeout applies to each attempt, the total duration of a request can
     * reach {@code (numberOfRetries + 1) * timeout} plus the waiting time.
     *
     * @param numberOfRetries The number of retries to attempt on transient errors (default: 0)
     * @return self
     * @throws IllegalArgumentException if the number is negative
     * @since 0.6.0
     * @since 2.0.0 Retry connection errors, 412 and 429 with backoff, reject negative numbers
     */
    public HTTPVaultConnectorBuilder withNumberOfRetries(final int numberOfRetries) {
        if (numberOfRetries < 0) {
            throw new IllegalArgumentException("Number of retries must not be negative");
        }
        this.numberOfRetries = numberOfRetries;
        return this;
    }

    /**
     * Get the number of retries to attempt on transient errors.
     *
     * @return The number of retries to attempt on transient errors (default: 0)
     */
    int getNumberOfRetries() {
        return this.numberOfRetries;
    }

    /**
     * Overall timeout per request attempt (connect, response headers and body).
     * Default: 60 seconds. {@code null} disables the timeout.
     *
     * @param timeout Timeout value
     * @return self
     * @since 0.6.0
     * @since 2.0.0 accepts {@link Duration} instead of milliseconds
     */
    public HTTPVaultConnectorBuilder withTimeout(final Duration timeout) {
        this.timeout = requirePositive(timeout);
        return this;
    }

    /**
     * Timeout for establishing the connection. Defaults to the overall timeout.
     *
     * @param connectTimeout Connect timeout value
     * @return self
     * @since 2.0.0
     */
    public HTTPVaultConnectorBuilder withConnectTimeout(final Duration connectTimeout) {
        this.connectTimeout = requirePositive(connectTimeout);
        return this;
    }

    /**
     * Get custom timeout for the HTTP connection.
     *
     * @return Timeout value.
     */
    Duration getTimeout() {
        return this.timeout;
    }

    /**
     * Get custom connect timeout for the HTTP connection.
     *
     * @return Connect timeout value ({@code null} = same as overall timeout).
     * @since 2.0.0
     */
    Duration getConnectTimeout() {
        return this.connectTimeout;
    }

    /**
     * Build command, produces connector after initialization.
     *
     * @return Vault Connector instance.
     */
    public HTTPVaultConnector build() {
        return new HTTPVaultConnector(this);
    }

    /**
     * Build connector and authenticate with token set in factory or from environment.
     *
     * @return Authenticated Vault connector instance.
     * @throws VaultConnectorException if authentication failed
     * @since 0.6.0
     */
    public HTTPVaultConnector buildAndAuth() throws VaultConnectorException {
        if (token == null) {
            throw new ConnectionException("No vault token provided, unable to authenticate.");
        }
        HTTPVaultConnector con = build();
        con.authToken(token);
        return con;
    }

    /**
     * Read given certificate file to X.509 certificate.
     *
     * @param cert Certificate string (optionally PEM)
     * @return X.509 Certificate object if parseable, else {@code null}
     * @throws TlsException on error
     * @since 1.5.0
     */
    private X509Certificate certificateFromString(final String cert) throws TlsException {
        // Check if PEM header is present in given string
        if (cert.contains("-BEGIN ") && cert.contains("-END")) {
            try (var is = new ByteArrayInputStream(cert.getBytes(StandardCharsets.UTF_8))) {
                return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(is);
            } catch (IOException | CertificateException e) {
                throw new TlsException("Unable to read certificate.", e);
            }
        }

        // Not am PEM string, skip
        return null;
    }

    /**
     * Read given certificate file to X.509 certificate.
     *
     * @param certFile Path to certificate file
     * @return X.509 Certificate object
     * @throws TlsException on error
     * @since 0.4.0
     */
    private X509Certificate certificateFromFile(final Path certFile) throws TlsException {
        try (var is = Files.newInputStream(certFile)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(is);
        } catch (IOException | CertificateException e) {
            throw new TlsException("Unable to read certificate.", e);
        }
    }

    /**
     * Parse duration string as used by the Vault CLI.
     * Accepts plain (decimal) seconds or a Go-style duration like {@code 1h2m3.5s}.
     *
     * @param value Duration string.
     * @return Parsed non-negative duration or {@code null}, if the value is malformed.
     */
    static Duration parseDuration(final String value) {
        try {
            if (value.matches("\\d+")) {
                return Duration.ofSeconds(Long.parseLong(value));
            }

            Matcher m = GO_DURATION_PART.matcher(value);
            BigDecimal nanos = BigDecimal.ZERO;
            int pos = 0;
            while (m.lookingAt()) {
                BigDecimal amount = new BigDecimal(m.group(1));
                long factor = switch (m.group(2)) {
                    case "ns" -> 1L;
                    case "us", "µs", "μs" -> 1_000L;
                    case "ms" -> 1_000_000L;
                    case "s" -> 1_000_000_000L;
                    case "m" -> 60_000_000_000L;
                    default -> 3_600_000_000_000L;  // h
                };
                nanos = nanos.add(amount.multiply(BigDecimal.valueOf(factor)));
                pos = m.end();
                m.region(pos, value.length());
            }

            if (pos == 0 || pos != value.length()) {
                return null;
            }
            return Duration.ofNanos(nanos.longValueExact());
        } catch (ArithmeticException | NumberFormatException e) {
            return null;
        }
    }

    private static Duration requirePositive(final Duration d) {
        if (d != null && (d.isZero() || d.isNegative())) {
            throw new IllegalArgumentException("Timeout must be positive");
        }
        return d;
    }
}
