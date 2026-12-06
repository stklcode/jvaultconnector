package de.stklcode.jvault.connector.internal;

import tools.jackson.core.JacksonException;

import de.stklcode.jvault.connector.exception.*;
import de.stklcode.jvault.connector.model.response.ErrorResponse;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.MapperFeature;
import tools.jackson.databind.PropertyNamingStrategies;
import tools.jackson.databind.cfg.DateTimeFeature;
import tools.jackson.databind.json.JsonMapper;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Collectors;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Helper class to bundle Vault HTTP requests.
 * <p>
 * A single {@link HttpClient} is created lazily on the first request and reused for all subsequent requests,
 * so connections and TLS sessions are pooled. It is released by {@link #close()}.
 *
 * @author Stefan Kalscheuer
 * @since 0.8 Extracted methods from {@link de.stklcode.jvault.connector.HTTPVaultConnector}.
 * @since 2.0.0 Reuse HTTP client, implements {@link AutoCloseable}, no longer {@link java.io.Serializable}
 */
public final class RequestHelper implements AutoCloseable {
    private static final String HEADER_VAULT_TOKEN = "X-Vault-Token";
    private static final String HEADER_RETRY_AFTER = "Retry-After";
    private static final Duration DEFAULT_RETRY_BASE_WAIT = Duration.ofMillis(500);
    private static final Duration DEFAULT_RETRY_MAX_WAIT = Duration.ofSeconds(5);

    private final String baseURL;                   // Base URL of Vault.
    private final Duration timeout;                 // Overall timeout per request attempt.
    private final Duration connectTimeout;          // Connect timeout.
    private final int retries;                      // Number of retries on transient errors.
    private final String tlsVersion;                // TLS version (#22).
    private final X509Certificate trustedCaCert;    // Trusted CA certificate.
    private final JsonMapper jsonMapper;
    private final Duration retryBaseWait = DEFAULT_RETRY_BASE_WAIT;   // Wait before first retry.
    private final Duration retryMaxWait = DEFAULT_RETRY_MAX_WAIT;     // Maximum wait between retries.

    private HttpClient client;                      // HTTP client, created on first request.
    private boolean closed;                         // Helper has been closed.

    /**
     * Constructor of the request helper.
     *
     * @param baseURL       The URL
     * @param retries       Number of retries on transient errors
     * @param timeout        Overall timeout per request attempt ({@code null} for no timeout)
     * @param connectTimeout Connect timeout ({@code null} to use the overall timeout)
     * @param tlsVersion     TLS Version.
     * @param trustedCaCert  Trusted CA certificate
     * @since 2.0.0 Timeouts as {@link Duration}, separate connect timeout
     */
    public RequestHelper(final String baseURL,
                         final int retries,
                         final Duration timeout,
                         final Duration connectTimeout,
                         final String tlsVersion,
                         final X509Certificate trustedCaCert) {
        this.baseURL = baseURL + (baseURL.endsWith("/") ? "" : "/");
        this.retries = retries;
        this.timeout = timeout;
        this.connectTimeout = connectTimeout != null ? connectTimeout : timeout;
        this.tlsVersion = tlsVersion;
        this.trustedCaCert = trustedCaCert;
        this.jsonMapper = JsonMapper.builder()
            .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
            .disable(DateTimeFeature.ADJUST_DATES_TO_CONTEXT_TIME_ZONE)
            .disable(DateTimeFeature.WRITE_DATES_WITH_CONTEXT_TIME_ZONE)
            .disable(MapperFeature.SORT_PROPERTIES_ALPHABETICALLY)
            .propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
            .build();
    }

    /**
     * Execute HTTP request using POST method.
     *
     * @param path    URL path (relative to base).
     * @param payload Map of payload values (will be converted to JSON).
     * @param token   Vault token (may be {@code null}).
     * @return HTTP response
     * @throws VaultConnectorException on connection error
     * @since 0.8 Added {@code token} parameter.
     */
    public String post(final String path, final Object payload, final String token) throws VaultConnectorException {
        // Initialize POST.
        var req = HttpRequest.newBuilder(URI.create(baseURL + path));

        // Generate JSON from payload.
        try {
            req.POST(HttpRequest.BodyPublishers.ofString(jsonMapper.writeValueAsString(payload), UTF_8));
        } catch (JacksonException e) {
            throw new InvalidRequestException(Error.PARSE_RESPONSE, e);
        }

        req.setHeader("Content-Type", "application/json; charset=utf-8");

        // Set X-Vault-Token header.
        if (token != null) {
            req.setHeader(HEADER_VAULT_TOKEN, token);
        }

        return request(req, retries);
    }

    /**
     * Execute HTTP request using POST method and parse JSON result.
     *
     * @param path    URL path (relative to base).
     * @param payload Map of payload values (will be converted to JSON).
     * @param token   Vault token (may be {@code null}).
     * @param target  Target class.
     * @param <T>     Target type.
     * @return HTTP response
     * @throws VaultConnectorException on connection error
     * @since 0.8
     */
    public <T> T post(final String path, final Object payload, final String token, final Class<T> target)
        throws VaultConnectorException {
        try {
            String response = post(path, payload, token);
            return jsonMapper.readValue(response, target);
        } catch (JacksonException e) {
            throw new InvalidResponseException(Error.PARSE_RESPONSE, e);
        }
    }

    /**
     * Execute HTTP request using POST method and expect empty (204) response.
     *
     * @param path    URL path (relative to base).
     * @param payload Map of payload values (will be converted to JSON).
     * @param token   Vault token (may be {@code null}).
     * @throws VaultConnectorException on connection error
     * @since 0.8
     */
    public void postWithoutResponse(final String path, final Object payload, final String token)
        throws VaultConnectorException {
        if (!post(path, payload, token).isEmpty()) {
            throw new InvalidResponseException(Error.UNEXPECTED_RESPONSE);
        }
    }

    /**
     * Execute HTTP request using PUT method.
     *
     * @param path    URL path (relative to base).
     * @param payload Map of payload values (will be converted to JSON).
     * @param token   Vault token (may be {@code null}).
     * @return HTTP response
     * @throws VaultConnectorException on connection error
     * @since 0.8 Added {@code token} parameter.
     */
    public String put(final String path, final Map<String, String> payload, final String token)
        throws VaultConnectorException {
        // Initialize PUT.
        var req = HttpRequest.newBuilder(URI.create(baseURL + path));

        // Generate JSON from payload.
        try {
            req.PUT(HttpRequest.BodyPublishers.ofString(jsonMapper.writeValueAsString(payload), UTF_8));
        } catch (JacksonException e) {
            throw new InvalidRequestException("Payload serialization failed", e);
        }

        req.setHeader("Content-Type", "application/json; charset=utf-8");

        // Set X-Vault-Token header.
        if (token != null) {
            req.setHeader(HEADER_VAULT_TOKEN, token);
        }

        return request(req, retries);
    }

    /**
     * Execute HTTP request using PUT method and parse JSON result.
     *
     * @param path    URL path (relative to base).
     * @param payload Map of payload values (will be converted to JSON).
     * @param token   Vault token (may be {@code null}).
     * @param target  Target class.
     * @param <T>     Target type.
     * @return HTTP response
     * @throws VaultConnectorException on connection error
     * @since 0.8
     */
    public <T> T put(final String path, final Map<String, String> payload, final String token, final Class<T> target)
        throws VaultConnectorException {
        try {
            String response = put(path, payload, token);
            return jsonMapper.readValue(response, target);
        } catch (JacksonException e) {
            throw new InvalidResponseException(Error.PARSE_RESPONSE, e);
        }
    }

    /**
     * Execute HTTP request using PUT method and expect empty (204) response.
     *
     * @param path    URL path (relative to base).
     * @param payload Map of payload values (will be converted to JSON).
     * @param token   Vault token (may be {@code null}).
     * @throws VaultConnectorException on connection error
     * @since 0.8
     */
    public void putWithoutResponse(final String path, final Map<String, String> payload, final String token)
        throws VaultConnectorException {
        if (!put(path, payload, token).isEmpty()) {
            throw new InvalidResponseException(Error.UNEXPECTED_RESPONSE);
        }
    }

    /**
     * Execute HTTP request using DELETE method.
     *
     * @param path  URL path (relative to base).
     * @param token Vault token (may be {@code null}).
     * @return HTTP response
     * @throws VaultConnectorException on connection error
     * @since 0.8 Added {@code token} parameter.
     */
    public String delete(final String path, final String token) throws VaultConnectorException {
        // Initialize DELETE.
        HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(baseURL + path)).DELETE();

        // Set X-Vault-Token header.
        if (token != null) {
            req.setHeader(HEADER_VAULT_TOKEN, token);
        }

        return request(req, retries);
    }

    /**
     * Execute HTTP request using DELETE method and expect empty (204) response.
     *
     * @param path  URL path (relative to base).
     * @param token Vault token (may be {@code null}).
     * @throws VaultConnectorException on connection error
     * @since 0.8
     */
    public void deleteWithoutResponse(final String path, final String token) throws VaultConnectorException {
        if (!delete(path, token).isEmpty()) {
            throw new InvalidResponseException(Error.UNEXPECTED_RESPONSE);
        }
    }

    /**
     * Execute HTTP request using GET method.
     *
     * @param path    URL path (relative to base).
     * @param payload Map of payload values (will be converted to JSON).
     * @param token   Vault token (may be {@code null}).
     * @return HTTP response
     * @throws VaultConnectorException on connection error
     * @since 0.8 Added {@code token} parameter.
     */
    public String get(final String path, final Map<String, String> payload, final String token)
        throws VaultConnectorException {
        // Add parameters to URI.
        var uriBuilder = new StringBuilder(baseURL + path);

        if (!payload.isEmpty()) {
            uriBuilder.append("?").append(
                payload.entrySet().stream()
                    .map(par -> encode(par.getKey()) + "=" + encode(par.getValue()))
                    .collect(Collectors.joining("&"))
            );
        }

        // Initialize GET.
        try {
            var req = HttpRequest.newBuilder(new URI(uriBuilder.toString()));

            // Set X-Vault-Token header.
            if (token != null) {
                req.setHeader(HEADER_VAULT_TOKEN, token);
            }

            return request(req, retries);
        } catch (URISyntaxException e) {
            /* this should never occur and may leak sensible information */
            throw new InvalidRequestException(Error.URI_FORMAT);
        }
    }

    /**
     * Execute HTTP request using GET method and parse JSON result to target class.
     *
     * @param path    URL path (relative to base).
     * @param payload Map of payload values (will be converted to JSON).
     * @param token   Vault token (may be {@code null}).
     * @param target  Target class.
     * @param <T>     Target type.
     * @return HTTP response
     * @throws VaultConnectorException on connection error
     * @since 0.8
     */
    public <T> T get(final String path, final Map<String, String> payload, final String token, final Class<T> target)
        throws VaultConnectorException {
        try {
            String response = get(path, payload, token);
            return jsonMapper.readValue(response, target);
        } catch (JacksonException e) {
            throw new InvalidResponseException(Error.PARSE_RESPONSE, e);
        }
    }

    /**
     * Encode URL part.
     * <p>
     * Percent-encodes the given value for use as a single path segment or query parameter (RFC 3986).
     * Spaces are encoded as {@code %20}. Vault reads a {@code +} in the path as a literal plus sign,
     * so the form encoding of {@link URLEncoder} would address a different object.
     *
     * @param part Path part to URL-encode and insert into the template
     * @return Encoded URL part
     * @since 1.5.3
     * @since 2.0.0 Encode spaces as {@code %20} instead of {@code +}
     */
    public static String encode(final String part) {
        /* URLEncoder applies form encoding. A literal "+" is already encoded as "%2B" at this point,
           so every remaining "+" represents a space. */
        return URLEncoder.encode(Objects.requireNonNullElse(part, ""), UTF_8).replace("+", "%20");
    }

    /**
     * Encode a multi-segment URL path, e.g. a secret key like {@code path/to/my secret}.
     * <p>
     * Each segment is encoded with {@link #encode(String)}, the separating slashes are preserved.
     *
     * @param path Path to encode, segments separated by {@code /}
     * @return Encoded path
     * @since 2.0.0
     */
    public static String encodePath(final String path) {
        if (path == null) {
            return "";
        }

        return Arrays.stream(path.split("/", -1))
            .map(RequestHelper::encode)
            .collect(Collectors.joining("/"));
    }

    /**
     * Execute prepared HTTP request and return result.
     * <p>
     * Transient errors are retried up to the configured number of times, waiting with exponential backoff
     * (and jitter) between attempts. A {@code Retry-After} header of the response takes precedence, but is
     * limited to the maximum wait time. Retryable are
     * <ul>
     *     <li>connection errors and timeouts (except TLS handshake errors and interruption),</li>
     *     <li>status codes 412 (consistency, Vault Enterprise), 429 (rate limit) and 5xx except 501.</li>
     * </ul>
     *
     * @param requestBuilder Prepared request.
     * @param retries        Number of retries.
     * @return HTTP response
     * @throws VaultConnectorException on connection error
     * @since 2.0.0 Retry connection errors, 412 and 429 with backoff between attempts, do not retry 501
     */
    private String request(final HttpRequest.Builder requestBuilder, final int retries) throws VaultConnectorException {
        // Set JSON Header.
        requestBuilder.setHeader("accept", "application/json");
        HttpRequest request = requestBuilder.build();

        for (int attempt = 0; ; attempt++) {
            boolean retriesLeft = attempt < retries;

            // Not inside the try-block, a closed helper or TLS initialization error is never retried.
            HttpClient httpClient = client();

            HttpResponse<String> response;
            try {
                response = send(httpClient, request);
            } catch (ConnectionException e) {
                if (retriesLeft && isRetryable(e)) {
                    pause(attempt, null);
                    continue;
                }
                throw e;
            }

            if (retriesLeft && isRetryable(response.statusCode())) {
                pause(attempt, response);
                continue;
            }

            return handleResponse(response);
        }
    }

    /**
     * Evaluate the final response of a request.
     *
     * @param response HTTP response.
     * @return Response body ({@code ""} for 204)
     * @throws VaultConnectorException if the response indicates an error
     * @since 2.0.0 Extracted from {@link #request(HttpRequest.Builder, int)}
     */
    private String handleResponse(final HttpResponse<String> response) throws VaultConnectorException {
        return switch (response.statusCode()) {
            case 200 -> Objects.requireNonNullElse(response.body(), "");
            case 204 -> "";
            case 403 -> throw new PermissionDeniedException();
            default -> throw handleError(response);
        };
    }

    /**
     * Check if the given status code indicates a transient error worth retrying.
     *
     * @param statusCode HTTP status code.
     * @return {@code true} for 412, 429 and 5xx except 501
     * @since 2.0.0
     */
    private static boolean isRetryable(final int statusCode) {
        return statusCode == 412 || statusCode == 429 || (statusCode >= 500 && statusCode < 600 && statusCode != 501);
    }

    /**
     * Check if the given connection error is worth retrying.
     * Interruption and TLS handshake errors (e.g. untrusted certificate) are not.
     *
     * @param e Connection exception.
     * @return {@code true} if the request should be retried
     * @since 2.0.0
     */
    private static boolean isRetryable(final ConnectionException e) {
        if (Thread.currentThread().isInterrupted()) {
            return false;
        }

        for (Throwable cause = e.getCause(); cause != null; cause = cause.getCause()) {
            if (cause instanceof InterruptedException || cause instanceof SSLHandshakeException) {
                return false;
            }
        }

        return true;
    }

    /**
     * Wait before the next retry.
     * <p>
     * Uses exponential backoff with jitter, i.e. a random value between half and full of
     * {@code retryBaseWait * 2^attempt}, limited to {@code retryMaxWait}.
     * A {@code Retry-After} header (in seconds) takes precedence, limited to {@code retryMaxWait} as well.
     *
     * @param attempt  Number of the failed attempt, starting at 0.
     * @param response Response of the failed attempt ({@code null} on connection errors).
     * @throws ConnectionException if the thread is interrupted while waiting
     * @since 2.0.0
     */
    private void pause(final int attempt, final HttpResponse<String> response) throws ConnectionException {
        long maxMillis = retryMaxWait.toMillis();
        long waitMillis;

        Long retryAfter = response == null ? null : response.headers().firstValue(HEADER_RETRY_AFTER)
            .map(RequestHelper::parseRetryAfter)
            .orElse(null);

        if (retryAfter != null) {
            waitMillis = Math.min(retryAfter, maxMillis);
        } else {
            long backoff = Math.min(retryBaseWait.toMillis() << Math.min(attempt, 30), maxMillis);
            waitMillis = backoff / 2 + ThreadLocalRandom.current().nextLong(backoff / 2 + 1);
        }

        try {
            Thread.sleep(waitMillis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ConnectionException(Error.CONNECTION, e);
        }
    }

    /**
     * Parse a {@code Retry-After} header value. Only the delay-seconds format is supported.
     *
     * @param value Header value.
     * @return Delay in milliseconds or {@code null}, if the value is not a non-negative number of seconds
     * @since 2.0.0
     */
    private static Long parseRetryAfter(final String value) {
        try {
            long seconds = Long.parseLong(value.trim());
            return seconds >= 0 ? TimeUnit.SECONDS.toMillis(seconds) : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /**
     * Get the HTTP client, create it on first use.
     *
     * @return The HTTP client
     * @throws ConnectionException if the helper has been closed
     * @throws TlsException        if the SSL context could not be initialized
     * @since 2.0.0
     */
    private synchronized HttpClient client() throws VaultConnectorException {
        if (closed) {
            throw new ConnectionException(Error.CLOSED);
        }

        if (client == null) {
            var clientBuilder = HttpClient.newBuilder();

            // Set connect timeout, if defined.
            if (connectTimeout != null) {
                clientBuilder.connectTimeout(connectTimeout);
            }

            // Set custom SSL context.
            clientBuilder.sslContext(createSSLContext());

            client = clientBuilder.build();
        }

        return client;
    }

    /**
     * Close the helper and release the HTTP client.
     * <p>
     * Subsequent requests fail with a {@link ConnectionException}. Closing an already closed helper has no effect.
     * On Java 21 and later, this waits for running requests to complete.
     *
     * @since 2.0.0
     */
    @Override
    public void close() {
        HttpClient c;
        synchronized (this) {
            closed = true;
            c = client;
            client = null;
        }

        if (c instanceof AutoCloseable closeable) {
            // HttpClient is AutoCloseable since Java 21. Earlier versions release resources on garbage collection.
            try {
                closeable.close();
            } catch (Exception ignored) {
                // Ignore.
            }
        }
    }

    /**
     * Send the request and wait for the complete response, enforcing the overall timeout.
     * <p>
     * {@link HttpRequest.Builder#timeout(Duration)} only covers the time until response headers are received,
     * so the deadline is enforced on the response future, which completes after the body has been read.
     *
     * @param client  HTTP client.
     * @param request HTTP request.
     * @return HTTP response with body
     * @throws ConnectionException on connection errors, timeouts or interruption
     * @since 2.0.0
     */
    private HttpResponse<String> send(final HttpClient client, final HttpRequest request) throws ConnectionException {
        var future = client.sendAsync(request, HttpResponse.BodyHandlers.ofString(UTF_8));
        try {
            if (timeout != null) {
                return future.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
            } else {
                return future.get();
            }
        } catch (TimeoutException e) {
            future.cancel(true);
            throw new ConnectionException(Error.TIMEOUT, e);
        } catch (InterruptedException e) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            throw new ConnectionException(Error.CONNECTION, e);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof HttpTimeoutException) {
                throw new ConnectionException(Error.TIMEOUT, e.getCause());
            }
            throw new ConnectionException(Error.CONNECTION, e.getCause());
        }
    }

    /**
     * Create a custom SSL context from trusted CA certificate.
     *
     * @return The context.
     * @throws TlsException An error occurred during initialization of the SSL context.
     * @since 0.8.0
     * @since 0.10 Generate {@link SSLContext} instead of Apache {@code SSLConnectionSocketFactory}
     */
    private SSLContext createSSLContext() throws TlsException {
        try {
            // Create context.
            var sslContext = SSLContext.getInstance(tlsVersion);

            if (trustedCaCert != null) {
                // Create Keystore with trusted certificate.
                var keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
                keyStore.load(null, null);
                keyStore.setCertificateEntry("trustedCert", trustedCaCert);

                // Initialize TrustManager.
                var tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(keyStore);
                sslContext.init(null, tmf.getTrustManagers(), null);
            } else {
                sslContext.init(null, null, null);
            }

            return sslContext;
        } catch (CertificateException | NoSuchAlgorithmException | KeyStoreException | IOException |
                 KeyManagementException e) {
            throw new TlsException(Error.INIT_SSL_CONTEXT, e);
        }
    }

    /**
     * Handle unsuccessful response. Throw detailed exception if possible.
     *
     * @param response The raw HTTP response (assuming status code 5xx)
     * @return VaultConnectorException Expected exception with details to throw
     */
    private VaultConnectorException handleError(final HttpResponse<String> response) throws VaultConnectorException {
        var body = response.body();
        if (body == null || body.isBlank()) {
            // Throw exception without details, if response entity is empty.
            return new InvalidResponseException(Error.RESPONSE_CODE, response.statusCode());
        }

        ErrorResponse er = null;
        try {
            er = jsonMapper.readValue(body, ErrorResponse.class);
        } catch (JacksonException ignored) {
            // Unparsable error body, fall back to generic exception.
        }

        // Check for "permission denied" response.
        if (er != null && er.errors() != null && !er.errors().isEmpty() && er.errors().get(0).equals("permission denied")) {
            return new PermissionDeniedException();
        }

        // Throw exception without details.
        return new InvalidResponseException(Error.RESPONSE_CODE, response.statusCode(), String.valueOf(er));
    }
}
