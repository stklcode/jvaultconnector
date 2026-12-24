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

/**
 * Vault API path constants.
 *
 * @author Stefan Kalscheuer
 * @since 1.5.3
 */
public final class VaultApiPath {
    // Base paths
    private static final String SYS = "sys";
    private static final String AUTH = "auth";

    // System paths
    public static final String SYS_AUTH = SYS + "/auth";
    public static final String SYS_LEASES_RENEW = SYS + "/leases/renew";
    public static final String SYS_LEASES_REVOKE = SYS + "/leases/revoke/";
    public static final String SYS_HEALTH = SYS + "/health";
    public static final String SYS_SEAL = SYS + "/seal";
    public static final String SYS_SEAL_STATUS = SYS + "/seal-status";
    public static final String SYS_UNSEAL = SYS + "/unseal";

    // Auth paths
    public static final String AUTH_PREFIX = AUTH + "/";
    public static final String AUTH_TOKEN = AUTH + "/token";
    public static final String AUTH_USERPASS_LOGIN = AUTH + "/userpass/login/";

    // AppRole auth paths (relative to mount point)
    public static final String APPROLE_LOGIN = "/login";
    public static final String APPROLE_ROLE = "/role";

    // JWT auth paths (relative to mount point)
    public static final String JWT_LOGIN = "/login";

    // Token operations
    public static final String TOKEN_LOOKUP = "/lookup";
    public static final String TOKEN_LOOKUP_SELF = "/lookup-self";
    public static final String TOKEN_CREATE = "/create";
    public static final String TOKEN_CREATE_ORPHAN = "/create-orphan";
    public static final String TOKEN_ROLES = "/roles";

    // Secret engine paths
    public static final String SECRET_DATA = "/data/";
    public static final String SECRET_METADATA = "/metadata/";
    public static final String SECRET_DELETE = "/delete/";
    public static final String SECRET_UNDELETE = "/undelete/";
    public static final String SECRET_DESTROY = "/destroy/";

    // Transit engine paths (relative to mount point)
    public static final String TRANSIT_ENCRYPT = "/encrypt/";
    public static final String TRANSIT_DECRYPT = "/decrypt/";
    public static final String TRANSIT_HASH = "/hash/";

    // PKI engine paths (relative to mount point)
    public static final String PKI_ISSUE = "/issue/";
    public static final String PKI_ISSUER_ISSUE = "/issuer/%s/issue/%s";
    public static final String PKI_REVOKE = "/revoke";
    public static final String PKI_CA_CERT = "/cert/ca";
    public static final String PKI_ISSUER_CERT = "/issuer/%s/json";

    // DB engine paths (relative to mount point)
    public static final String DB_CREDS = "/creds/";

    /**
     * Private constructor to prevent instantiation.
     */
    private VaultApiPath() {
        // Utility class
    }
}
