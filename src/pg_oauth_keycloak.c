/*-------------------------------------------------------------------------
 * pg_oauth_keycloak.c
 *
 * PostgreSQL 18/19 OAuth Validator Module — Keycloak Integration
 *
 * Implements the PG18+ OAuthValidatorCallbacks ABI:
 *   - _PG_oauth_validator_module_init() returning OAuthValidatorCallbacks*
 *   - startup_cb, validate_cb, shutdown_cb callbacks
 *   - JWKS-based JWT signature validation (offline), JWKS cached in a
 *     server-wide shared memory segment (DSM registry)
 *   - Token introspection via RFC 7662 (online), with the same claim
 *     checks (iss/aud/azp/typ/exp) as the offline path
 *   - The validator itself enforces "token identity == requested role"
 *     (safe with delegate_ident_mapping=1) and refuses SUPERUSER /
 *     BYPASSRLS roles by default
 *   - Token claims exported as tamper-proof session GUCs for RLS
 *
 * Build:  make && make install
 * Config: oauth_validator_libraries = 'pg_oauth_keycloak'
 *         (also add it to shared_preload_libraries so the session GUCs
 *          are registered in EVERY backend, including non-OAuth ones)
 *
 * SPDX-License-Identifier: PostgreSQL
 *-------------------------------------------------------------------------
 */

#include "postgres.h"
#include "fmgr.h"
#include "access/htup_details.h"
#include "catalog/pg_authid.h"
#include "libpq/oauth.h"          /* PG18: OAuthValidatorCallbacks, etc.  */
#include "storage/dsm_registry.h"
#include "storage/spin.h"
#include "utils/guc.h"
#include "utils/memutils.h"
#include "utils/elog.h"
#include "utils/syscache.h"
#include "lib/stringinfo.h"
#include "miscadmin.h"

/* Third-party / system headers */
#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <jansson.h>              /* JSON parsing                          */
#include <string.h>
#include <time.h>

PG_MODULE_MAGIC;

/* ----------------------------------------------------------------
 * Constants
 * ---------------------------------------------------------------- */
#define MAX_CACHED_KEYS    32
#define MAX_KID_LEN       128
#define MAX_ALG_LEN        16     /* e.g. "RS256" — stored per JWK key     */
#define MAX_URL_LEN      2048
#define MAX_HTTP_RESPONSE (1024 * 1024)   /* 1 MB — prevent unbounded alloc */
#define MAX_TOKEN_LEN     (64 * 1024)     /* 64 KB — reject oversized tokens */
#define MAX_JWKS_SHM      (128 * 1024)    /* largest JWKS document we cache  */
#define MIN_JWKS_REFETCH_INTERVAL  10     /* seconds between kid-miss refetches */
#define MAX_SESSION_VAR_LEN  8192
#define CLOCK_SKEW_SECS      30

/* ----------------------------------------------------------------
 * Validation result: three-state enum
 *
 *   VAL_OK     — processed, check info->authorized
 *   VAL_DENIED — token explicitly rejected (do NOT fall back)
 *   VAL_ERROR  — technical failure (fallback only where configured)
 * ---------------------------------------------------------------- */
typedef enum ValResult
{
    VAL_OK,
    VAL_DENIED,
    VAL_ERROR
} ValResult;

/* ----------------------------------------------------------------
 * GUC parameters  (postgresql.conf)
 * ---------------------------------------------------------------- */
static char *kc_realm_url        = NULL;
static char *kc_client_id        = NULL;
static char *kc_client_secret    = NULL;
static bool  kc_use_introspection = false;
static bool  kc_introspection_fallback = false;
static int   kc_jwks_cache_ttl   = 3600;
static int   kc_http_timeout     = 10;
static bool  kc_verify_ssl       = true;
static char *kc_identity_claim   = NULL;
static bool  kc_match_role       = true;
static bool  kc_allow_privileged = false;
static char *kc_export_claims    = NULL;

/* Session variables — set during authentication, read-only for users. */
static bool  kc_session_authenticated  = false;
static char *kc_session_sub            = NULL;
static char *kc_session_email          = NULL;
static char *kc_session_scopes         = NULL;
static char *kc_session_roles          = NULL;
static char *kc_session_groups         = NULL;
static char *kc_session_resource_roles = NULL;
static char *kc_session_roles_json     = NULL;
static char *kc_session_groups_json    = NULL;
static char *kc_session_claims         = NULL;

static bool  gucs_defined   = false;
static bool  curl_ready     = false;

/* ----------------------------------------------------------------
 * Internal types
 * ---------------------------------------------------------------- */

typedef struct JwksKey
{
    char      kid[MAX_KID_LEN];
    char      alg[MAX_ALG_LEN];
    EVP_PKEY *pkey;
} JwksKey;

/* Backend-local parsed copy of the shared JWKS document */
typedef struct JwksCache
{
    JwksKey  keys[MAX_CACHED_KEYS];
    int      count;
    uint64   generation;          /* shared generation this was parsed from */
} JwksCache;

/*
 * Server-wide JWKS cache, in a named DSM segment.  Every backend used to
 * fetch the JWKS on its first login (one HTTP request per connection, and
 * two per connection with a bogus kid) which turns the database into a
 * request amplifier against Keycloak.  The shared copy plus a shared
 * rate limit for kid-miss refetches fixes that.
 */
typedef struct KcShared
{
    slock_t  mutex;
    uint64   generation;          /* bumped on every successful store */
    time_t   fetched_at;
    time_t   fetch_started;       /* someone is fetching (stampede guard) */
    time_t   last_miss_refetch;   /* global kid-miss rate limit */
    uint32   len;
    char     json[MAX_JWKS_SHM];
} KcShared;

typedef struct HttpBuf
{
    char  *data;
    size_t len;
} HttpBuf;

typedef struct KcPrivateState
{
    JwksCache  jwks_cache;
} KcPrivateState;

typedef struct TokenInfo
{
    char *username;           /* identity (identity_claim) */
    char *sub;
    char *email;
    char *scopes;             /* space-separated */
    char *realm_roles;        /* comma-separated */
    char *groups;             /* comma-separated */
    char *resource_roles;     /* comma-separated client:role */
    char *realm_roles_json;   /* JSON array */
    char *groups_json;        /* JSON array */
    char *claims_json;        /* JSON object of oauth_keycloak.export_claims */
    bool  authorized;
} TokenInfo;


/* ----------------------------------------------------------------
 * Forward declarations
 * ---------------------------------------------------------------- */
void _PG_init(void);

static void kc_startup(ValidatorModuleState *state);
static bool kc_validate(const ValidatorModuleState *state,
                        const char *token,
                        const char *role,
                        ValidatorModuleResult *result);
static void kc_shutdown(ValidatorModuleState *state);

static ValResult validate_via_jwks(KcPrivateState *priv,
                                   const char *token,
                                   TokenInfo *info);
static ValResult validate_via_introspection(const char *token,
                                            TokenInfo *info);
static ValResult accept_claims(json_t *claims, TokenInfo *info);
static bool role_allowed(const char *role, const char *identity);

static void extract_token_metadata(json_t *claims, TokenInfo *info);
static void set_session_variables(const TokenInfo *info);
static void free_token_info(TokenInfo *info);

static KcShared *get_shared(void);
static bool      ensure_jwks(KcPrivateState *priv, bool force);
static bool      parse_jwks_into(KcPrivateState *priv, const char *json, size_t len,
                                 uint64 generation);
static void      clear_local_keys(KcPrivateState *priv);
static JwksKey  *find_key(KcPrivateState *priv, const char *kid);
static EVP_PKEY *jwk_to_evp(json_t *jwk);

static bool     verify_jwt_signature(const char *header_b64,
                                     const char *payload_b64,
                                     const char *sig_b64,
                                     EVP_PKEY *pkey,
                                     const char *alg);
static json_t  *decode_jwt_payload(const char *payload_b64);
static bool     validate_jwt_claims(json_t *claims);

static char    *http_request(const char *url, const char *post_fields,
                             long *http_code_out);
static size_t   curl_write_cb(char *ptr, size_t size, size_t nmemb,
                              void *userdata);

static char    *base64url_decode(const char *input, size_t *out_len);
static void     define_gucs(void);

static bool     check_realm_url(char **newval, void **extra, GucSource source);
static bool     check_verify_ssl(bool *newval, void **extra, GucSource source);
static bool     check_identity_claim(char **newval, void **extra, GucSource source);


static const OAuthValidatorCallbacks validator_callbacks = {
    .magic       = PG_OAUTH_VALIDATOR_MAGIC,
    .startup_cb  = kc_startup,
    .shutdown_cb = kc_shutdown,
    .validate_cb = kc_validate,
};


/* ================================================================
 * Library load.
 *
 * SECURITY: the session GUCs must be *registered* in every backend
 * that RLS policies run in.  If they are not, "oauth_keycloak.*" is
 * just a user-settable placeholder and any password/peer/cert session
 * can SET oauth_keycloak.session_groups = '/admin'.  Defining them in
 * _PG_init and listing the library in shared_preload_libraries closes
 * that; MarkGUCPrefixReserved additionally rejects unknown names.
 * ================================================================ */
void
_PG_init(void)
{
    define_gucs();
}

const OAuthValidatorCallbacks *
_PG_oauth_validator_module_init(void)
{
    define_gucs();

    if (!curl_ready)
    {
        curl_global_init(CURL_GLOBAL_ALL);
        curl_ready = true;
    }

    ereport(DEBUG1,
            (errmsg("pg_oauth_keycloak: module initialised (realm=%s, introspection=%s)",
                    kc_realm_url ? kc_realm_url : "(not set)",
                    kc_use_introspection ? "on" : "off")));

    return &validator_callbacks;
}


static void
kc_startup(ValidatorModuleState *state)
{
    state->private_data = MemoryContextAllocZero(TopMemoryContext,
                                                 sizeof(KcPrivateState));
}


static void
kc_shutdown(ValidatorModuleState *state)
{
    KcPrivateState *priv = (KcPrivateState *) state->private_data;

    if (priv)
    {
        clear_local_keys(priv);
        pfree(priv);
        state->private_data = NULL;
    }
}


/* ================================================================
 * Main validate callback
 * ================================================================ */
static bool
kc_validate(const ValidatorModuleState *state,
            const char *token,
            const char *role,
            ValidatorModuleResult *result)
{
    KcPrivateState *priv = (KcPrivateState *) state->private_data;
    TokenInfo       info;
    ValResult       vr;

    result->authorized = false;
    result->authn_id   = NULL;
    memset(&info, 0, sizeof(info));

    if (!kc_realm_url || kc_realm_url[0] == '\0' ||
        !kc_client_id || kc_client_id[0] == '\0')
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: oauth_keycloak.realm_url and "
                        "oauth_keycloak.client_id must be configured")));
        return false;
    }

    if (!token || strlen(token) > MAX_TOKEN_LEN)
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: token missing or exceeds maximum length")));
        return true;
    }

    /*
     * Strategy:
     *   use_introspection = on  → introspection; JWKS fallback on technical
     *                             error ONLY if introspection_fallback = on
     *                             (otherwise revocation would fail open)
     *   use_introspection = off → JWKS; introspection on technical error
     *                             (introspection is at least as strict)
     * VAL_DENIED never falls back.
     */
    if (kc_use_introspection)
    {
        vr = validate_via_introspection(token, &info);
        if (vr == VAL_ERROR && kc_introspection_fallback)
        {
            ereport(LOG,
                    (errmsg("pg_oauth_keycloak: introspection unavailable, "
                            "falling back to offline JWKS validation")));
            vr = validate_via_jwks(priv, token, &info);
        }
    }
    else
    {
        vr = validate_via_jwks(priv, token, &info);
        if (vr == VAL_ERROR &&
            kc_client_secret && kc_client_secret[0] != '\0')
            vr = validate_via_introspection(token, &info);
    }

    if (vr != VAL_OK || !info.authorized || !info.username)
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: token %s for role \"%s\"",
                        vr == VAL_ERROR ? "could not be validated (technical error)"
                                        : "not authorized",
                        role)));
        result->authn_id = info.username ? pstrdup(info.username) : NULL;
        free_token_info(&info);
        return true;
    }

    /* Authenticated.  Now authorise the requested role. */
    result->authn_id = pstrdup(info.username);

    if (!role_allowed(role, info.username))
    {
        free_token_info(&info);
        return true;            /* authorized stays false */
    }

    result->authorized = true;
    set_session_variables(&info);

    ereport(LOG,
            (errmsg("pg_oauth_keycloak: authenticated identity \"%s\" for role \"%s\"",
                    info.username, role)));

    free_token_info(&info);
    return true;
}


/*
 * Authorisation of the requested PostgreSQL role.
 *
 * SECURITY (CRITICAL FIX): with delegate_ident_mapping=1 PostgreSQL skips
 * pg_ident.conf entirely and trusts result->authorized.  The previous
 * version never looked at `role`, so any valid token could log in as ANY
 * role — including the bootstrap superuser.  The validator cannot tell
 * whether delegation is on for the matching HBA line, so it always checks.
 *
 * Privileged roles (SUPERUSER or BYPASSRLS) are refused by default: they
 * silently bypass every RLS policy this module is meant to feed, and a
 * single mis-provisioned IdP account must not become a superuser login.
 * pg_authid is readable through the syscache during authentication (the
 * built-in password methods rely on the same thing).
 */
static bool
role_allowed(const char *role, const char *identity)
{
    HeapTuple   tup;

    if (kc_match_role && strcmp(role, identity) != 0)
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: identity \"%s\" may not connect as role \"%s\"",
                        identity, role),
                 errhint("Set oauth_keycloak.match_role_to_identity = off only when "
                         "pg_ident.conf maps identities (never with delegate_ident_mapping=1).")));
        return false;
    }

    if (kc_allow_privileged)
        return true;

    tup = SearchSysCache1(AUTHNAME, CStringGetDatum(role));
    if (!HeapTupleIsValid(tup))
        return false;           /* unknown role; PostgreSQL would fail anyway */

    {
        Form_pg_authid f = (Form_pg_authid) GETSTRUCT(tup);
        bool        privileged = f->rolsuper || f->rolbypassrls;

        ReleaseSysCache(tup);
        if (privileged)
        {
            ereport(COMMERROR,
                    (errmsg("pg_oauth_keycloak: role \"%s\" is SUPERUSER or BYPASSRLS; "
                            "refusing OAuth login", role),
                     errhint("Set oauth_keycloak.allow_privileged_roles = on to permit this.")));
            return false;
        }
    }
    return true;
}


static void
free_token_info(TokenInfo *info)
{
    char **fields[] = {&info->username, &info->sub, &info->email, &info->scopes,
                       &info->realm_roles, &info->groups, &info->resource_roles,
                       &info->realm_roles_json, &info->groups_json,
                       &info->claims_json};

    for (int i = 0; i < (int) lengthof(fields); i++)
        if (*fields[i])
            pfree(*fields[i]);
    memset(info, 0, sizeof(TokenInfo));
}


/* ================================================================
 * Common post-validation step for both paths: claim checks, identity
 * extraction and metadata export.
 * ================================================================ */
static ValResult
accept_claims(json_t *claims, TokenInfo *info)
{
    const char *ident;

    if (!validate_jwt_claims(claims))
        return VAL_DENIED;

    ident = json_string_value(json_object_get(claims, kc_identity_claim));
    if (!ident || ident[0] == '\0')
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: token has no \"%s\" claim",
                        kc_identity_claim)));
        return VAL_DENIED;
    }

    /* An e-mail address is only an identity once Keycloak has verified it */
    if (strcmp(kc_identity_claim, "email") == 0 &&
        !json_is_true(json_object_get(claims, "email_verified")))
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: identity_claim is email but email_verified is not true")));
        return VAL_DENIED;
    }

    info->username   = pstrdup(ident);
    info->authorized = true;
    extract_token_metadata(claims, info);
    return VAL_OK;
}


/* ================================================================
 * JWKS / JWT offline validation path
 * ================================================================ */
static ValResult
validate_via_jwks(KcPrivateState *priv,
                  const char *token,
                  TokenInfo *info)
{
    char       *jwt, *dot1, *dot2, *header, *payload, *sig;
    char       *hdr_raw;
    size_t      hdr_len;
    json_t     *hdr_json, *claims;
    json_error_t jerr;
    const char *kid_raw, *alg_raw;
    char       *kid = NULL, *alg = NULL;
    JwksKey    *jwks_key;
    ValResult   vr = VAL_DENIED;

    info->authorized = false;

    jwt  = pstrdup(token);
    dot1 = strchr(jwt, '.');
    if (!dot1)
        goto out;
    *dot1 = '\0';
    header  = jwt;
    payload = dot1 + 1;
    dot2    = strchr(payload, '.');
    if (!dot2)
        goto out;
    *dot2 = '\0';
    sig = dot2 + 1;
    if (strchr(sig, '.'))           /* JWE / extra segments: not ours */
        goto out;

    hdr_raw = base64url_decode(header, &hdr_len);
    if (!hdr_raw)
        goto out;
    hdr_json = json_loadb(hdr_raw, hdr_len, 0, &jerr);
    pfree(hdr_raw);
    if (!json_is_object(hdr_json))
    {
        json_decref(hdr_json);
        goto out;
    }

    kid_raw = json_string_value(json_object_get(hdr_json, "kid"));
    alg_raw = json_string_value(json_object_get(hdr_json, "alg"));

    /* Allow-list, exact match.  Never trust alg beyond this list. */
    if (!alg_raw || (strcmp(alg_raw, "RS256") != 0 &&
                     strcmp(alg_raw, "RS384") != 0 &&
                     strcmp(alg_raw, "RS512") != 0))
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: unsupported or missing JWT alg")));
        json_decref(hdr_json);
        goto out;
    }
    if (kid_raw && strlen(kid_raw) >= MAX_KID_LEN)
    {
        json_decref(hdr_json);
        goto out;
    }

    kid = kid_raw ? pstrdup(kid_raw) : NULL;
    alg = pstrdup(alg_raw);
    json_decref(hdr_json);

    if (!ensure_jwks(priv, false))
    {
        vr = VAL_ERROR;
        goto out;
    }

    jwks_key = find_key(priv, kid);
    if (!jwks_key && ensure_jwks(priv, true))   /* key rotation; rate-limited */
        jwks_key = find_key(priv, kid);

    if (!jwks_key)
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: no JWKS key matches the token's kid")));
        goto out;
    }

    if (jwks_key->alg[0] != '\0' && strcmp(alg, jwks_key->alg) != 0)
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: JWT alg does not match JWK alg '%s'",
                        jwks_key->alg)));
        goto out;
    }

    if (EVP_PKEY_base_id(jwks_key->pkey) != EVP_PKEY_RSA)
        goto out;

    if (!verify_jwt_signature(header, payload, sig, jwks_key->pkey, alg))
        goto out;

    claims = decode_jwt_payload(payload);
    if (!json_is_object(claims))
    {
        json_decref(claims);
        goto out;
    }
    vr = accept_claims(claims, info);
    json_decref(claims);

out:
    pfree(jwt);
    if (kid)
        pfree(kid);
    if (alg)
        pfree(alg);
    return vr;
}


/* ================================================================
 * Token Introspection path (RFC 7662)
 *
 * SECURITY FIXES:
 *   - The POST body is built in a growable buffer.  It used to be a fixed
 *     8 KB array: tokens > ~8 KB (many groups) were truncated together
 *     with client_id/client_secret, Keycloak answered 401, that was
 *     treated as a technical error and the JWKS fallback accepted even
 *     REVOKED tokens.
 *   - Client credentials go in HTTP Basic auth (client_secret_basic).
 *   - An active:true response is NOT enough: Keycloak returns active:true
 *     for any valid token of the realm, whatever client it was issued to.
 *     The response is put through the same iss/aud/azp/typ/exp checks.
 * ================================================================ */
static ValResult
validate_via_introspection(const char *token, TokenInfo *info)
{
    char            url[MAX_URL_LEN];
    char           *escaped;
    StringInfoData  body;
    char           *resp;
    long            http_code = 0;
    json_t         *root;
    json_error_t    jerr;
    ValResult       vr;

    info->authorized = false;

    if (!kc_client_secret || kc_client_secret[0] == '\0')
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: introspection requires oauth_keycloak.client_secret")));
        return VAL_ERROR;
    }

    snprintf(url, sizeof(url),
             "%s/protocol/openid-connect/token/introspect", kc_realm_url);

    escaped = curl_easy_escape(NULL, token, 0);
    if (!escaped)
        return VAL_ERROR;
    initStringInfo(&body);
    appendStringInfo(&body, "token=%s&token_type_hint=access_token", escaped);
    curl_free(escaped);

    resp = http_request(url, body.data, &http_code);
    pfree(body.data);

    if (!resp)
    {
        if (http_code == 401 || http_code == 403)
            ereport(COMMERROR,
                    (errmsg("pg_oauth_keycloak: introspection endpoint rejected the "
                            "client credentials (HTTP %ld) — check client_id/client_secret",
                            http_code)));
        return VAL_ERROR;
    }

    root = json_loads(resp, 0, &jerr);
    pfree(resp);
    if (!json_is_object(root))
    {
        json_decref(root);
        return VAL_ERROR;
    }

    if (!json_is_true(json_object_get(root, "active")))
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: introspection: token not active")));
        json_decref(root);
        return VAL_DENIED;
    }

    vr = accept_claims(root, info);
    json_decref(root);
    return vr;
}


/* ================================================================
 * Token metadata extraction
 * ================================================================ */

/*
 * Append string array elements to a comma list and a JSON array.
 * Entries containing ',' are left out of the comma list (they would
 * split into two entries in string_to_array()) but kept in the JSON one.
 */
static void
append_list(json_t *arr, const char *prefix, StringInfo csv, json_t *jarr)
{
    size_t  idx;
    json_t *v;

    json_array_foreach(arr, idx, v)
    {
        const char *s = json_string_value(v);
        char       *full;

        if (!s || s[0] == '\0')
            continue;
        full = prefix ? psprintf("%s:%s", prefix, s) : pstrdup(s);

        if (strlen(full) + json_array_size(jarr) * 4 > MAX_SESSION_VAR_LEN)
        {
            pfree(full);
            break;
        }
        json_array_append_new(jarr, json_string(full));

        if (strchr(full, ',') != NULL)
            ereport(LOG,
                    (errmsg("pg_oauth_keycloak: value \"%s\" contains ',' and is "
                            "omitted from the comma-separated variable; use the "
                            "*_json variable", full)));
        else if (csv->len + strlen(full) + 1 <= MAX_SESSION_VAR_LEN)
        {
            if (csv->len > 0)
                appendStringInfoChar(csv, ',');
            appendStringInfoString(csv, full);
        }
        pfree(full);
    }
}

/*
 * DO NOT call jansson's json_object() from this file: the postgres
 * executable exports its own SQL function json_object(PG_FUNCTION_ARGS)
 * and the dynamic linker binds our reference to THAT symbol, which then
 * reads garbage as a text[] ("wrong number of array subscripts",
 * "compressed pglz data is corrupt").  json_pack() resolves inside
 * libjansson, whose internal calls are bound locally.
 */
static json_t *
new_json_object(void)
{
    return json_pack("{}");
}

static char *
json_to_pstr(json_t *j)
{
    char *s = json_dumps(j, JSON_COMPACT | JSON_ENSURE_ASCII | JSON_ENCODE_ANY);
    char *r;

    if (!s)
        return NULL;
    if (strlen(s) > MAX_SESSION_VAR_LEN)
    {
        free(s);
        return NULL;
    }
    r = pstrdup(s);
    free(s);
    return r;
}

static void
extract_token_metadata(json_t *claims, TokenInfo *info)
{
    const char     *s;
    json_t         *arr;
    StringInfoData  csv;
    json_t         *jarr;

    if ((s = json_string_value(json_object_get(claims, "sub"))))
        info->sub = pstrdup(s);
    if ((s = json_string_value(json_object_get(claims, "email"))))
        info->email = pstrdup(s);
    if ((s = json_string_value(json_object_get(claims, "scope"))))
        info->scopes = pstrdup(s);

    /* realm_access.roles */
    initStringInfo(&csv);
    jarr = json_array();
    arr = json_object_get(json_object_get(claims, "realm_access"), "roles");
    if (json_is_array(arr))
        append_list(arr, NULL, &csv, jarr);
    info->realm_roles = csv.data;
    info->realm_roles_json = json_to_pstr(jarr);
    json_decref(jarr);

    /* groups */
    initStringInfo(&csv);
    jarr = json_array();
    arr = json_object_get(claims, "groups");
    if (json_is_array(arr))
        append_list(arr, NULL, &csv, jarr);
    info->groups = csv.data;
    info->groups_json = json_to_pstr(jarr);
    json_decref(jarr);

    /* resource_access.<client>.roles → client:role */
    initStringInfo(&csv);
    jarr = json_array();
    {
        json_t     *ra = json_object_get(claims, "resource_access");
        const char *client;
        json_t     *cobj;

        if (json_is_object(ra))
            json_object_foreach(ra, client, cobj)
            {
                arr = json_object_get(cobj, "roles");
                if (json_is_array(arr))
                    append_list(arr, client, &csv, jarr);
            }
    }
    info->resource_roles = csv.data;
    json_decref(jarr);

    /*
     * Arbitrary claims selected by the DBA (e.g. a "department" user
     * attribute mapper), exported as one JSON object:
     *   current_setting('oauth_keycloak.session_claims')::jsonb ->> 'department'
     */
    {
        json_t *obj = new_json_object();

        if (kc_export_claims && kc_export_claims[0] != '\0')
        {
            char *list = pstrdup(kc_export_claims);
            char *save = NULL;

            for (char *name = strtok_r(list, ", ", &save); name;
                 name = strtok_r(NULL, ", ", &save))
            {
                json_t *v = json_object_get(claims, name);

                if (v)
                    json_object_set(obj, name, v);
            }
            pfree(list);
        }
        info->claims_json = json_to_pstr(obj);
        if (!info->claims_json)
            ereport(LOG,
                    (errmsg("pg_oauth_keycloak: exported claims exceed %d bytes; "
                            "session_claims left empty", MAX_SESSION_VAR_LEN)));
        json_decref(obj);
    }
}


/* ================================================================
 * Session GUCs.
 *
 * Registered PGC_SUSET + GUC_DISALLOW_IN_FILE, written with
 * PGC_S_OVERRIDE.  Non-superusers cannot SET / set_config / RESET them,
 * cannot pass them as startup options, and ALTER ROLE/DATABASE SET
 * values (lower source priority) are overridden.  Superusers CAN still
 * change them (SET has a higher source than OVERRIDE) — superusers
 * bypass RLS anyway.
 *
 * All variables are written on every successful login (empty when the
 * claim is absent) so that nothing from another source can survive.
 * ================================================================ */
static void
set_var(const char *name, const char *value)
{
    SetConfigOption(name, value ? value : "", PGC_SUSET, PGC_S_OVERRIDE);
}

static void
set_session_variables(const TokenInfo *info)
{
    set_var("oauth_keycloak.session_sub", info->sub);
    set_var("oauth_keycloak.session_email", info->email);
    set_var("oauth_keycloak.session_scopes", info->scopes);
    set_var("oauth_keycloak.session_roles", info->realm_roles);
    set_var("oauth_keycloak.session_groups", info->groups);
    set_var("oauth_keycloak.session_resource_roles", info->resource_roles);
    set_var("oauth_keycloak.session_roles_json",
            info->realm_roles_json ? info->realm_roles_json : "[]");
    set_var("oauth_keycloak.session_groups_json",
            info->groups_json ? info->groups_json : "[]");
    set_var("oauth_keycloak.session_claims",
            info->claims_json ? info->claims_json : "{}");
    set_var("oauth_keycloak.authenticated", "on");
}


/* ================================================================
 * Shared JWKS cache
 * ================================================================ */
#if PG_VERSION_NUM >= 190000
static void
shared_init(void *ptr, void *arg)
#else
static void
shared_init(void *ptr)
#endif
{
    KcShared *sh = (KcShared *) ptr;

    memset(sh, 0, sizeof(KcShared));
    SpinLockInit(&sh->mutex);
}

static KcShared *
get_shared(void)
{
    static KcShared *sh = NULL;
    bool        found;

    if (!sh)
#if PG_VERSION_NUM >= 190000
        sh = GetNamedDSMSegment("pg_oauth_keycloak", sizeof(KcShared),
                                shared_init, &found, NULL);
#else
        sh = GetNamedDSMSegment("pg_oauth_keycloak", sizeof(KcShared),
                                shared_init, &found);
#endif
    return sh;
}

/* Fetch the JWKS over HTTP and publish it in shared memory. */
static bool
fetch_and_publish(KcShared *sh)
{
    char        url[MAX_URL_LEN];
    char       *resp;
    long        code;
    size_t      len;
    json_t     *root;
    json_error_t jerr;
    bool        ok;

    snprintf(url, sizeof(url), "%s/protocol/openid-connect/certs", kc_realm_url);
    resp = http_request(url, NULL, &code);
    if (!resp)
        return false;

    len = strlen(resp);
    root = json_loadb(resp, len, 0, &jerr);
    ok = len < MAX_JWKS_SHM && json_is_array(json_object_get(root, "keys"));
    json_decref(root);
    if (!ok)
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: JWKS document invalid or larger than %d bytes",
                        MAX_JWKS_SHM)));
        pfree(resp);
        return false;
    }

    SpinLockAcquire(&sh->mutex);
    memcpy(sh->json, resp, len);
    sh->len = (uint32) len;
    sh->fetched_at = time(NULL);
    sh->fetch_started = 0;
    sh->generation++;
    SpinLockRelease(&sh->mutex);

    pfree(resp);
    ereport(LOG, (errmsg("pg_oauth_keycloak: JWKS refreshed from Keycloak")));
    return true;
}

/*
 * Make sure the backend-local key set is current.
 *   force = false: refresh only if the shared copy is missing/stale
 *   force = true : kid miss; refetch at most once per
 *                  MIN_JWKS_REFETCH_INTERVAL seconds server-wide
 */
static bool
ensure_jwks(KcPrivateState *priv, bool force)
{
    KcShared   *sh = get_shared();
    time_t      now = time(NULL);
    bool        do_fetch = false;
    uint64      gen;
    uint32      len;
    char       *copy;

    SpinLockAcquire(&sh->mutex);
    if (force)
    {
        if (now - sh->last_miss_refetch >= MIN_JWKS_REFETCH_INTERVAL)
        {
            sh->last_miss_refetch = now;
            do_fetch = true;
        }
    }
    else if (sh->len == 0 || now - sh->fetched_at > kc_jwks_cache_ttl)
    {
        /* stampede guard: one fetcher at a time, unless it seems stuck */
        if (sh->len == 0 || now - sh->fetch_started > kc_http_timeout + 1)
        {
            sh->fetch_started = now;
            do_fetch = true;
        }
    }
    SpinLockRelease(&sh->mutex);

    if (do_fetch && !fetch_and_publish(sh))
    {
        SpinLockAcquire(&sh->mutex);
        sh->fetch_started = 0;
        SpinLockRelease(&sh->mutex);
        /* fall through: a stale copy is better than nothing for force/TTL */
    }
    if (force && !do_fetch)
        return false;           /* rate-limited: nothing new to look at */

    /* Pull the shared copy into the backend if it is newer */
    SpinLockAcquire(&sh->mutex);
    gen = sh->generation;
    len = sh->len;
    SpinLockRelease(&sh->mutex);

    if (len == 0)
        return false;
    if (gen == priv->jwks_cache.generation && priv->jwks_cache.count > 0)
        return true;

    copy = palloc(MAX_JWKS_SHM);
    SpinLockAcquire(&sh->mutex);
    gen = sh->generation;
    len = sh->len;
    memcpy(copy, sh->json, len);
    SpinLockRelease(&sh->mutex);

    {
        bool ok = parse_jwks_into(priv, copy, len, gen);

        pfree(copy);
        return ok;
    }
}

static void
clear_local_keys(KcPrivateState *priv)
{
    for (int i = 0; i < priv->jwks_cache.count; i++)
        if (priv->jwks_cache.keys[i].pkey)
            EVP_PKEY_free(priv->jwks_cache.keys[i].pkey);
    memset(&priv->jwks_cache, 0, sizeof(JwksCache));
}

static bool
parse_jwks_into(KcPrivateState *priv, const char *json, size_t len, uint64 generation)
{
    json_error_t jerr;
    json_t     *root = json_loadb(json, len, 0, &jerr);
    json_t     *keys_arr = json_object_get(root, "keys");
    size_t      idx;
    json_t     *jwk;

    if (!json_is_array(keys_arr))
    {
        json_decref(root);
        return false;
    }

    clear_local_keys(priv);

    json_array_foreach(keys_arr, idx, jwk)
    {
        const char *use, *kid, *alg;
        EVP_PKEY   *pk;
        JwksKey    *slot;

        if (priv->jwks_cache.count >= MAX_CACHED_KEYS)
            break;
        use = json_string_value(json_object_get(jwk, "use"));
        if (use && strcmp(use, "sig") != 0)
            continue;
        kid = json_string_value(json_object_get(jwk, "kid"));
        alg = json_string_value(json_object_get(jwk, "alg"));
        if ((kid && strlen(kid) >= MAX_KID_LEN) || (alg && strlen(alg) >= MAX_ALG_LEN))
            continue;
        pk = jwk_to_evp(jwk);
        if (!pk)
            continue;

        slot = &priv->jwks_cache.keys[priv->jwks_cache.count++];
        strlcpy(slot->kid, kid ? kid : "", sizeof(slot->kid));
        strlcpy(slot->alg, alg ? alg : "", sizeof(slot->alg));
        slot->pkey = pk;
    }
    priv->jwks_cache.generation = generation;
    json_decref(root);
    return priv->jwks_cache.count > 0;
}

/*
 * Find a key by kid.  Without a kid, only an unambiguous single key is
 * returned.
 */
static JwksKey *
find_key(KcPrivateState *priv, const char *kid)
{
    if (!kid || kid[0] == '\0')
        return priv->jwks_cache.count == 1 ? &priv->jwks_cache.keys[0] : NULL;

    for (int i = 0; i < priv->jwks_cache.count; i++)
        if (strcmp(priv->jwks_cache.keys[i].kid, kid) == 0)
            return &priv->jwks_cache.keys[i];
    return NULL;
}

/* RSA JWK (n, e) → EVP_PKEY.  Keys under 2048 bits are rejected. */
static EVP_PKEY *
jwk_to_evp(json_t *jwk)
{
    const char *kty = json_string_value(json_object_get(jwk, "kty"));
    const char *n_b64, *e_b64;
    size_t      n_len, e_len;
    unsigned char *n_bin, *e_bin;
    BIGNUM     *bn_n, *bn_e;
    RSA        *rsa;
    EVP_PKEY   *pk;

    if (!kty || strcmp(kty, "RSA") != 0)
        return NULL;

    n_b64 = json_string_value(json_object_get(jwk, "n"));
    e_b64 = json_string_value(json_object_get(jwk, "e"));
    if (!n_b64 || !e_b64)
        return NULL;

    n_bin = (unsigned char *) base64url_decode(n_b64, &n_len);
    e_bin = (unsigned char *) base64url_decode(e_b64, &e_len);
    if (!n_bin || !e_bin || n_len < 256 || n_len > 2048 || e_len > 8)
    {
        if (n_bin) pfree(n_bin);
        if (e_bin) pfree(e_bin);
        return NULL;
    }

    bn_n = BN_bin2bn(n_bin, (int) n_len, NULL);
    bn_e = BN_bin2bn(e_bin, (int) e_len, NULL);
    pfree(n_bin);
    pfree(e_bin);
    if (!bn_n || !bn_e)
    {
        BN_free(bn_n);
        BN_free(bn_e);
        return NULL;
    }

    rsa = RSA_new();
    if (!rsa || RSA_set0_key(rsa, bn_n, bn_e, NULL) != 1)
    {
        BN_free(bn_n);
        BN_free(bn_e);
        RSA_free(rsa);
        return NULL;
    }
    pk = EVP_PKEY_new();
    if (!pk || EVP_PKEY_set1_RSA(pk, rsa) != 1)
    {
        RSA_free(rsa);
        EVP_PKEY_free(pk);
        return NULL;
    }
    RSA_free(rsa);
    return pk;
}


/* ================================================================
 * JWT signature verification
 * ================================================================ */
static bool
verify_jwt_signature(const char *header_b64,
                     const char *payload_b64,
                     const char *sig_b64,
                     EVP_PKEY *pkey,
                     const char *alg)
{
    const EVP_MD   *md;
    size_t          input_len, sig_len;
    char           *input;
    unsigned char  *sig_bin;
    EVP_MD_CTX     *ctx;
    bool            ok = false;

    if (strcmp(alg, "RS256") == 0)
        md = EVP_sha256();
    else if (strcmp(alg, "RS384") == 0)
        md = EVP_sha384();
    else if (strcmp(alg, "RS512") == 0)
        md = EVP_sha512();
    else
        return false;

    input_len = strlen(header_b64) + 1 + strlen(payload_b64);
    input = psprintf("%s.%s", header_b64, payload_b64);

    sig_bin = (unsigned char *) base64url_decode(sig_b64, &sig_len);
    if (!sig_bin)
    {
        pfree(input);
        return false;
    }

    ERR_clear_error();
    ctx = EVP_MD_CTX_new();
    if (ctx &&
        EVP_DigestVerifyInit(ctx, NULL, md, NULL, pkey) == 1 &&
        EVP_DigestVerifyUpdate(ctx, input, input_len) == 1 &&
        EVP_DigestVerifyFinal(ctx, sig_bin, sig_len) == 1)
        ok = true;
    ERR_clear_error();

    if (!ok)
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: JWT signature verification failed")));

    EVP_MD_CTX_free(ctx);
    pfree(input);
    pfree(sig_bin);
    return ok;
}


static json_t *
decode_jwt_payload(const char *payload_b64)
{
    size_t       len;
    char        *raw = base64url_decode(payload_b64, &len);
    json_t      *j;
    json_error_t jerr;

    if (!raw)
        return NULL;
    j = json_loadb(raw, len, 0, &jerr);
    pfree(raw);
    return j;
}

/*
 * Claim checks shared by the JWT and the introspection path:
 * exp (required), nbf, iss (exact), typ == Bearer, aud contains
 * client_id, azp == client_id when there are several audiences.
 */
static bool
validate_jwt_claims(json_t *claims)
{
    time_t      now = time(NULL);
    json_t     *exp_j = json_object_get(claims, "exp");
    json_t     *nbf_j = json_object_get(claims, "nbf");
    json_t     *aud_j = json_object_get(claims, "aud");
    const char *iss = json_string_value(json_object_get(claims, "iss"));
    const char *typ = json_string_value(json_object_get(claims, "typ"));
    bool        aud_match = false;

    if (!json_is_integer(exp_j))
    {
        ereport(COMMERROR, (errmsg("pg_oauth_keycloak: token missing 'exp' claim")));
        return false;
    }
    if ((json_int_t) now > json_integer_value(exp_j) + CLOCK_SKEW_SECS)
    {
        ereport(COMMERROR, (errmsg("pg_oauth_keycloak: token expired")));
        return false;
    }
    if (json_is_integer(nbf_j) &&
        (json_int_t) now < json_integer_value(nbf_j) - CLOCK_SKEW_SECS)
    {
        ereport(COMMERROR, (errmsg("pg_oauth_keycloak: token not yet valid")));
        return false;
    }

    if (!iss || strcmp(iss, kc_realm_url) != 0)
    {
        ereport(COMMERROR, (errmsg("pg_oauth_keycloak: issuer mismatch")));
        return false;
    }

    if (!typ || strcmp(typ, "Bearer") != 0)
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: token type is not 'Bearer'")));
        return false;
    }

    if (json_is_string(aud_j))
        aud_match = strcmp(json_string_value(aud_j), kc_client_id) == 0;
    else if (json_is_array(aud_j))
    {
        size_t  idx;
        json_t *val;

        json_array_foreach(aud_j, idx, val)
        {
            const char *a = json_string_value(val);

            if (a && strcmp(a, kc_client_id) == 0)
            {
                aud_match = true;
                break;
            }
        }
    }
    if (!aud_match)
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: audience does not include client_id '%s'",
                        kc_client_id)));
        return false;
    }

    if (json_is_array(aud_j) && json_array_size(aud_j) > 1)
    {
        const char *azp = json_string_value(json_object_get(claims, "azp"));

        if (!azp || strcmp(azp, kc_client_id) != 0)
        {
            ereport(COMMERROR,
                    (errmsg("pg_oauth_keycloak: azp mismatch for multi-audience token")));
            return false;
        }
    }

    return true;
}


/* ================================================================
 * HTTP (libcurl)
 * ================================================================ */
static size_t
curl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    HttpBuf *buf = (HttpBuf *) userdata;
    size_t   bytes = size * nmemb;
    char    *n;

    if (nmemb != 0 && bytes / nmemb != size)
        return 0;
    if (buf->len + bytes > MAX_HTTP_RESPONSE)
        return 0;

    /* never ereport(ERROR) here: a longjmp through libcurl is undefined */
    n = repalloc_extended(buf->data, buf->len + bytes + 1, MCXT_ALLOC_NO_OOM);
    if (!n)
        return 0;
    buf->data = n;
    memcpy(buf->data + buf->len, ptr, bytes);
    buf->len += bytes;
    buf->data[buf->len] = '\0';
    return bytes;
}

/*
 * GET (post_fields == NULL) or form POST with client_secret_basic auth.
 * Returns palloc'd body on 2xx, NULL otherwise (*http_code_out set).
 */
static char *
http_request(const char *url, const char *post_fields, long *http_code_out)
{
    CURL       *curl = curl_easy_init();
    HttpBuf     buf;
    CURLcode    rc;
    long        http_code = 0;
    char       *user = NULL, *pass = NULL;

    *http_code_out = 0;
    if (!curl)
        return NULL;

    buf.data = palloc(1);
    buf.data[0] = '\0';
    buf.len = 0;

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long) kc_http_timeout);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, (long) kc_http_timeout);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXFILESIZE, (long) MAX_HTTP_RESPONSE);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https,http");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, kc_verify_ssl ? 1L : 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, kc_verify_ssl ? 2L : 0L);
    curl_easy_setopt(curl, CURLOPT_SSLVERSION, (long) CURL_SSLVERSION_TLSv1_2);

    if (post_fields)
    {
        /* RFC 6749 §2.3.1: form-urlencode id and secret, then Basic */
        user = curl_easy_escape(curl, kc_client_id, 0);
        pass = curl_easy_escape(curl, kc_client_secret, 0);
        if (!user || !pass)
            goto fail;
        curl_easy_setopt(curl, CURLOPT_HTTPAUTH, (long) CURLAUTH_BASIC);
        curl_easy_setopt(curl, CURLOPT_USERNAME, user);
        curl_easy_setopt(curl, CURLOPT_PASSWORD, pass);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, post_fields);
    }

    rc = curl_easy_perform(curl);
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    *http_code_out = http_code;

    if (rc != CURLE_OK)
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: request to %s failed: %s",
                        url, curl_easy_strerror(rc))));
        goto fail;
    }
    if (http_code < 200 || http_code >= 300)
    {
        ereport(COMMERROR,
                (errmsg("pg_oauth_keycloak: %s returned HTTP %ld", url, http_code)));
        goto fail;
    }

    if (pass)
        explicit_bzero(pass, strlen(pass));
    curl_free(user);
    curl_free(pass);
    curl_easy_cleanup(curl);
    return buf.data;

fail:
    if (pass)
        explicit_bzero(pass, strlen(pass));
    curl_free(user);
    curl_free(pass);
    curl_easy_cleanup(curl);
    pfree(buf.data);
    return NULL;
}


/* ================================================================
 * Base64url decode (RFC 4648 §5).  Strict: only the url-safe alphabet,
 * no padding, no whitespace, canonical length.
 * ================================================================ */
static char *
base64url_decode(const char *input, size_t *out_len)
{
    size_t          in_len, padded, max_out;
    char           *b64;
    unsigned char  *out;
    int             decoded;

    if (!input || input[0] == '\0')
        return NULL;
    in_len = strlen(input);
    if (in_len > MAX_TOKEN_LEN || in_len % 4 == 1)
        return NULL;

    for (size_t i = 0; i < in_len; i++)
    {
        char c = input[i];

        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return NULL;
    }

    padded = in_len + (4 - in_len % 4) % 4;
    b64 = palloc(padded + 1);
    for (size_t i = 0; i < in_len; i++)
        b64[i] = input[i] == '-' ? '+' : input[i] == '_' ? '/' : input[i];
    for (size_t i = in_len; i < padded; i++)
        b64[i] = '=';
    b64[padded] = '\0';

    max_out = (padded / 4) * 3;
    out = palloc(max_out + 1);
    decoded = EVP_DecodeBlock(out, (const unsigned char *) b64, (int) padded);
    pfree(b64);
    if (decoded < 0)
    {
        pfree(out);
        return NULL;
    }
    *out_len = (size_t) decoded - (padded - in_len);
    out[*out_len] = '\0';
    return (char *) out;
}


/* ================================================================
 * GUC check hooks
 * ================================================================ */

/*
 * realm_url: https://, or http:// to a loopback address only.  Plain
 * HTTP to anything else lets a network attacker serve their own JWKS.
 */
static bool
check_realm_url(char **newval, void **extra, GucSource source)
{
    const char *val = *newval;

    if (!val || val[0] == '\0')
        return true;

    for (const char *p = val; *p; p++)
        if (*p <= ' ' || *p == 127)
        {
            GUC_check_errdetail("realm_url contains whitespace or control characters");
            return false;
        }

    if (strncmp(val, "https://", 8) == 0)
        return true;

    if (strncmp(val, "http://", 7) == 0)
    {
        const char *h = val + 7;
        static const char *const loopback[] = {"127.0.0.1", "localhost", "[::1]"};

        for (int i = 0; i < (int) lengthof(loopback); i++)
        {
            size_t n = strlen(loopback[i]);

            if (strncmp(h, loopback[i], n) == 0 &&
                (h[n] == ':' || h[n] == '/' || h[n] == '\0'))
                return true;
        }
        GUC_check_errdetail("realm_url must use https:// (http:// is allowed for loopback only)");
        return false;
    }

    GUC_check_errdetail("realm_url must start with https://");
    return false;
}

static bool
check_verify_ssl(bool *newval, void **extra, GucSource source)
{
    if (!*newval)
        ereport(WARNING,
                (errmsg("pg_oauth_keycloak: oauth_keycloak.verify_ssl is disabled — "
                        "all Keycloak HTTPS traffic is vulnerable to MITM attacks")));
    return true;
}

static bool
check_identity_claim(char **newval, void **extra, GucSource source)
{
    const char *v = *newval;

    if (v && (strcmp(v, "preferred_username") == 0 ||
              strcmp(v, "sub") == 0 || strcmp(v, "email") == 0))
        return true;
    GUC_check_errdetail("identity_claim must be preferred_username, sub or email");
    return false;
}


/* ================================================================
 * GUC definitions (idempotent: may be reached from _PG_init and from
 * _PG_oauth_validator_module_init in the same process)
 * ================================================================ */
static void
define_session_var(const char *name, const char *desc, char **var)
{
    DefineCustomStringVariable(name, desc, NULL, var, "",
                               PGC_SUSET,
                               GUC_DISALLOW_IN_FILE | GUC_NOT_IN_SAMPLE,
                               NULL, NULL, NULL);
}

static void
define_gucs(void)
{
    if (gucs_defined)
        return;
    gucs_defined = true;

    DefineCustomStringVariable("oauth_keycloak.realm_url",
        "Keycloak realm base URL (e.g. https://kc.example.com/realms/myrealm)",
        NULL, &kc_realm_url, "", PGC_SIGHUP, 0, check_realm_url, NULL, NULL);

    DefineCustomStringVariable("oauth_keycloak.client_id",
        "Client ID: required audience of accepted tokens; introspection client",
        NULL, &kc_client_id, "", PGC_SIGHUP, 0, NULL, NULL, NULL);

    DefineCustomStringVariable("oauth_keycloak.client_secret",
        "Client secret for token introspection",
        NULL, &kc_client_secret, "", PGC_SIGHUP,
        GUC_SUPERUSER_ONLY | GUC_NO_SHOW_ALL, NULL, NULL, NULL);

    DefineCustomBoolVariable("oauth_keycloak.use_introspection",
        "Validate tokens online via introspection (honours revocation)",
        NULL, &kc_use_introspection, false, PGC_SIGHUP, 0, NULL, NULL, NULL);

    DefineCustomBoolVariable("oauth_keycloak.introspection_fallback",
        "With use_introspection, fall back to offline JWKS validation when "
        "Keycloak is unreachable (revocation then fails open)",
        NULL, &kc_introspection_fallback, false, PGC_SIGHUP, 0, NULL, NULL, NULL);

    DefineCustomIntVariable("oauth_keycloak.jwks_cache_ttl",
        "Seconds to cache JWKS public keys (server-wide)",
        NULL, &kc_jwks_cache_ttl, 3600, 60, 86400, PGC_SIGHUP, GUC_UNIT_S,
        NULL, NULL, NULL);

    DefineCustomIntVariable("oauth_keycloak.http_timeout",
        "HTTP request timeout in seconds",
        NULL, &kc_http_timeout, 10, 1, 60, PGC_SIGHUP, GUC_UNIT_S,
        NULL, NULL, NULL);

    DefineCustomBoolVariable("oauth_keycloak.verify_ssl",
        "Verify Keycloak TLS certificate",
        NULL, &kc_verify_ssl, true, PGC_SIGHUP, 0, check_verify_ssl, NULL, NULL);

    DefineCustomStringVariable("oauth_keycloak.identity_claim",
        "Claim used as authenticated identity: preferred_username, sub or email",
        NULL, &kc_identity_claim, "preferred_username", PGC_SIGHUP, 0,
        check_identity_claim, NULL, NULL);

    DefineCustomBoolVariable("oauth_keycloak.match_role_to_identity",
        "Require the requested role name to equal the token identity. Must be "
        "on when delegate_ident_mapping=1 is used",
        NULL, &kc_match_role, true, PGC_SIGHUP, 0, NULL, NULL, NULL);

    DefineCustomBoolVariable("oauth_keycloak.allow_privileged_roles",
        "Allow OAuth logins to SUPERUSER or BYPASSRLS roles",
        NULL, &kc_allow_privileged, false, PGC_SIGHUP, 0, NULL, NULL, NULL);

    DefineCustomStringVariable("oauth_keycloak.export_claims",
        "Comma-separated top-level claims exported as JSON in "
        "oauth_keycloak.session_claims (e.g. 'department,groups')",
        NULL, &kc_export_claims, "", PGC_SIGHUP, 0, NULL, NULL, NULL);

    /* ---- per-session, validator-written, read-only to users ---- */
    DefineCustomBoolVariable("oauth_keycloak.authenticated",
        "true when this session was authenticated by pg_oauth_keycloak",
        NULL, &kc_session_authenticated, false, PGC_SUSET,
        GUC_DISALLOW_IN_FILE | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);

    define_session_var("oauth_keycloak.session_sub",
                       "OAuth subject (set by validator)", &kc_session_sub);
    define_session_var("oauth_keycloak.session_email",
                       "OAuth e-mail (set by validator)", &kc_session_email);
    define_session_var("oauth_keycloak.session_scopes",
                       "OAuth scopes, space-separated (set by validator)", &kc_session_scopes);
    define_session_var("oauth_keycloak.session_roles",
                       "Realm roles, comma-separated (set by validator)", &kc_session_roles);
    define_session_var("oauth_keycloak.session_groups",
                       "Groups, comma-separated (set by validator)", &kc_session_groups);
    define_session_var("oauth_keycloak.session_resource_roles",
                       "client:role pairs, comma-separated (set by validator)",
                       &kc_session_resource_roles);
    define_session_var("oauth_keycloak.session_roles_json",
                       "Realm roles as JSON array (set by validator)", &kc_session_roles_json);
    define_session_var("oauth_keycloak.session_groups_json",
                       "Groups as JSON array (set by validator)", &kc_session_groups_json);
    define_session_var("oauth_keycloak.session_claims",
                       "Exported claims as JSON object (set by validator)", &kc_session_claims);

    MarkGUCPrefixReserved("oauth_keycloak");
}
