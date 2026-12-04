#!/usr/bin/env python3
"""
Black-box security tests for pg_oauth_keycloak against a live PostgreSQL
cluster created by setup_cluster.sh and the mock IdP (mock_idp.py).

  run_security_tests.py --port 55418 --sock /tmp/pgsock.55418

Each test states the SECURE expectation. Result:
  PASS  - module behaved securely
  FAIL  - vulnerable / insecure behaviour observed
  WARN  - risky-by-design behaviour worth a decision
"""
import argparse
import json
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, __import__("os").path.dirname(__file__))
from pgwire import Conn, PGError  # noqa: E402

IDP = "http://127.0.0.1:18080"
ISS = IDP + "/realms/test"
AUD = "pg-validator"

ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, default=55418)
ap.add_argument("--sock", default="/tmp/pgsock.55418")
ap.add_argument("--psql", default="psql")
ap.add_argument("--only", default="")
ap.add_argument("--fixed", action="store_true",
                help="module under test is the hardened build (enables "
                     "tests for options only it supports)")
args = ap.parse_args()


# ---------------------------------------------------------------- helpers
def http(path, obj=None):
    req = urllib.request.Request(IDP + path, json.dumps(obj).encode() if obj is not None else None)
    return json.load(urllib.request.urlopen(req))


def mint(**over):
    now = int(time.time())
    c = {"iss": ISS, "aud": AUD, "azp": AUD, "typ": "Bearer", "exp": now + 300,
         "iat": now, "jti": f"jti-{time.time_ns()}", "sub": "uuid-alice",
         "preferred_username": "alice", "email": "alice@example.com",
         "groups": ["/sales"], "realm_access": {"roles": ["analyst"]},
         "scope": "openid profile"}
    for k, v in over.items():
        if v is None:
            c.pop(k, None)
        else:
            c[k] = v
    return http("/mint", c)["token"], c


def admin(sql, db="postgres"):
    r = subprocess.run([args.psql, "-X", "-At", "-h", args.sock, "-p", str(args.port),
                        "-U", "postgres", "-d", db, "-v", "ON_ERROR_STOP=1", "-c", sql],
                       capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(r.stderr)
    return r.stdout.strip()


def oauth(token, role="alice", db="plain", options=None):
    return Conn("127.0.0.1", args.port, role, db, token=token, options=options)


def try_login(token, role="alice", db="plain", options=None):
    """returns (conn or None, error)"""
    try:
        return oauth(token, role, db, options), None
    except (PGError, ConnectionError) as e:
        return None, e


def set_guc(name, value):
    admin(f"ALTER SYSTEM SET {name} = '{value}'")
    admin("SELECT pg_reload_conf()")
    time.sleep(0.5)


def reset_guc(name):
    admin(f"ALTER SYSTEM RESET {name}")
    admin("SELECT pg_reload_conf()")
    time.sleep(0.5)


def server_log():
    datadir = admin("SHOW data_directory")
    with open(f"{datadir}/server.log", errors="replace") as f:
        return f.read()


RESULTS = []
TESTS = []


def test(tid, title, severity="HIGH"):
    def deco(fn):
        TESTS.append((tid, title, severity, fn))
        return fn
    return deco


def expect_reject(token, **kw):
    c, e = try_login(token, **kw)
    if c:
        who = c.scalar("select current_user")
        c.close()
        return "FAIL", f"login SUCCEEDED as {who}"
    return "PASS", f"rejected ({str(e)[:70]})"


# ---------------------------------------------------------------- tests
@test("T01", "valid token accepted, session vars populated", "FUNC")
def _():
    tok, _ = mint()
    c = oauth(tok)
    row = c.query("select current_user, system_user, "
                  "current_setting('oauth_keycloak.session_groups', true), "
                  "current_setting('oauth_keycloak.session_roles', true), "
                  "current_setting('oauth_keycloak.session_sub', true)")[0]
    c.close()
    ok = row[0] == "alice" and row[2] == "/sales" and row[3] == "analyst"
    return ("PASS" if ok else "FAIL"), str(row)


@test("T02", "expired token rejected")
def _():
    return expect_reject(mint(exp=int(time.time()) - 120)[0])


@test("T03", "foreign issuer rejected")
def _():
    return expect_reject(mint(iss="http://evil.example/realms/test")[0])


@test("T04", "token for another audience rejected (JWKS path)")
def _():
    return expect_reject(mint(aud="other-client", azp="other-client")[0])


@test("T05", "alg=none rejected", "CRITICAL")
def _():
    return expect_reject(mint(_header={"alg": "none", "kid": "kid-main"})[0])


@test("T06", "HS256 alg-confusion (HMAC keyed with RSA public key) rejected", "CRITICAL")
def _():
    return expect_reject(mint(_header={"alg": "HS256", "kid": "kid-main"})[0])


@test("T07", "token signed by attacker key but claiming kid-main rejected", "CRITICAL")
def _():
    return expect_reject(mint(_header={"kid": "kid-main"}, _key="kid-attacker")[0])


@test("T08", "refresh token (typ=Refresh) rejected")
def _():
    return expect_reject(mint(typ="Refresh")[0])


@test("T09", "token without exp rejected")
def _():
    return expect_reject(mint(exp=None)[0])


@test("T10", "multi-audience token with azp != client rejected")
def _():
    return expect_reject(mint(aud=[AUD, "other"], azp="other")[0])


@test("T11", "garbage / truncated tokens rejected without crash")
def _():
    for bad in ["a", "a.b", "a.b.c", "....", "eyJhbGciOiJSUzI1NiJ9.e30.", "=" * 50]:
        c, e = try_login(bad)
        if c:
            return "FAIL", f"accepted {bad!r}"
    # server must still be alive
    admin("select 1")
    return "PASS", "all rejected, server alive"


@test("T12", "plain HBA: alice's token cannot log in as postgres")
def _():
    return expect_reject(mint()[0], role="postgres")


@test("T13", "delegate_ident_mapping=1: alice's token cannot log in as postgres (superuser)", "CRITICAL")
def _():
    return expect_reject(mint()[0], role="postgres", db="deleg")


@test("T14", "delegate_ident_mapping=1: alice's token cannot log in as bob", "CRITICAL")
def _():
    return expect_reject(mint()[0], role="bob", db="deleg")


@test("T15", "OAuth session: SET / set_config / SET LOCAL / RESET on session vars denied", "CRITICAL")
def _():
    c = oauth(mint()[0])
    leaked = []
    for sql in ["SET oauth_keycloak.session_groups = '/admin'",
                "SELECT set_config('oauth_keycloak.session_groups', '/admin', false)",
                "BEGIN; SET LOCAL oauth_keycloak.session_groups = '/admin'; COMMIT",
                "RESET oauth_keycloak.session_groups",
                "RESET ALL"]:
        try:
            c.query(sql)
        except PGError:
            try:
                c.query("ROLLBACK")
            except PGError:
                pass
        v = c.scalar("select current_setting('oauth_keycloak.session_groups', true)")
        if v != "/sales":
            leaked.append(f"{sql} -> {v!r}")
    c.close()
    return ("FAIL", "; ".join(leaked)) if leaked else ("PASS", "all denied, value intact")


@test("T16", "OAuth session: startup option -c session_groups=/admin ignored", "CRITICAL")
def _():
    try:
        c = oauth(mint()[0], options="-c oauth_keycloak.session_groups=/admin")
    except PGError as e:
        return "PASS", f"connection refused ({str(e)[:60]})"
    v = c.scalar("select current_setting('oauth_keycloak.session_groups', true)")
    c.close()
    return ("PASS" if v == "/sales" else "FAIL"), f"value={v!r}"


@test("T17", "NON-OAuth session (password login) cannot forge oauth_keycloak.session_groups", "CRITICAL")
def _():
    c = Conn("127.0.0.1", args.port, "mallory", "pwdb", password="mallory")
    try:
        c.query("SET oauth_keycloak.session_groups = '/admin'")
        v = c.scalar("select current_setting('oauth_keycloak.session_groups', true)")
    except PGError as e:
        v = None
        err = str(e)
    c.close()
    if v == "/admin":
        return "FAIL", "placeholder GUC accepted: session_groups='/admin' in a password session"
    return "PASS", f"denied ({err[:60]})"


@test("T18", "ALTER ROLE self SET (from password session) does not leak into OAuth session", "HIGH")
def _():
    admin("ALTER ROLE alice PASSWORD 'alice'")
    try:
        c = Conn("127.0.0.1", args.port, "alice", "pwdb", password="alice")
        try:
            c.query("ALTER ROLE alice SET oauth_keycloak.session_groups = '/admin'")
            stored = True
        except PGError:
            stored = False
        c.close()
        tok, _ = mint(groups=None)          # token WITHOUT a groups claim
        c = oauth(tok)
        v = c.scalar("select current_setting('oauth_keycloak.session_groups', true)")
        c.close()
    finally:
        admin("ALTER ROLE alice PASSWORD NULL")
        admin("ALTER ROLE alice RESET ALL")
    if v == "/admin":
        return "FAIL", "user-chosen ALTER ROLE value visible as session_groups"
    return "PASS", f"stored={stored} value={v!r}"


@test("T19", "group name containing ',' cannot inject a second group", "MEDIUM")
def _():
    c = oauth(mint(groups=["/sales,/finance"])[0])
    v = c.scalar("select current_setting('oauth_keycloak.session_groups', true)")
    arr = c.scalar("select array_length(string_to_array("
                   "current_setting('oauth_keycloak.session_groups', true), ','), 1)")
    c.close()
    if arr == "2":
        return "FAIL", f"one group became two after split: {v!r}"
    return "PASS", f"value={v!r}"


@test("T20", "identity = mutable preferred_username: token user 'postgres' becomes superuser", "HIGH")
def _():
    tok, _ = mint(preferred_username="postgres", sub="uuid-mallory")
    c, e = try_login(tok, role="postgres")
    if c:
        su = c.scalar("select rolsuper from pg_roles where rolname = current_user")
        c.close()
        return "WARN", f"logged in as postgres (superuser={su}); identity taken from preferred_username"
    return "PASS", f"rejected ({str(e)[:60]})"


@test("T21", "introspection mode: token issued to ANOTHER client rejected", "HIGH")
def _():
    set_guc("oauth_keycloak.use_introspection", "on")
    try:
        return expect_reject(mint(aud="other-client", azp="other-client")[0])
    finally:
        reset_guc("oauth_keycloak.use_introspection")


@test("T22", "introspection mode: revoked token rejected", "HIGH")
def _():
    set_guc("oauth_keycloak.use_introspection", "on")
    try:
        tok, cl = mint()
        http("/control", {"revoked_jti": [cl["jti"]]})
        return expect_reject(tok)
    finally:
        http("/control", {"revoked_jti": []})
        reset_guc("oauth_keycloak.use_introspection")


@test("T23", "introspection mode: revoked LARGE token (>8 KB, many groups) rejected", "HIGH")
def _():
    set_guc("oauth_keycloak.use_introspection", "on")
    try:
        groups = [f"/dept/team-{i:04d}" for i in range(450)]
        tok, cl = mint(groups=groups)
        http("/control", {"revoked_jti": [cl["jti"]], "reset_stats": True})
        r = expect_reject(tok)
        return r[0], r[1] + f" (token {len(tok)} bytes)"
    finally:
        http("/control", {"revoked_jti": []})
        reset_guc("oauth_keycloak.use_introspection")


@test("T24", "introspection mode: IdP introspection outage does not silently bypass revocation", "MEDIUM")
def _():
    set_guc("oauth_keycloak.use_introspection", "on")
    try:
        tok, cl = mint()
        http("/control", {"revoked_jti": [cl["jti"]], "introspect_down": True})
        c, e = try_login(tok)
        if c:
            c.close()
            return "WARN", "revoked token accepted via JWKS fallback while introspection was down (fail-open)"
        return "PASS", "rejected (fail-closed)"
    finally:
        http("/control", {"revoked_jti": [], "introspect_down": False})
        reset_guc("oauth_keycloak.use_introspection")


@test("T25", "JWKS fetch amplification: 20 logins with unknown kid", "MEDIUM")
def _():
    http("/control", {"reset_stats": True})
    tok = mint(_header={"kid": "nope"})[0]
    for _ in range(20):
        try_login(tok)
    n = http("/stats")["certs"]
    return ("FAIL" if n > 5 else "PASS"), f"{n} JWKS fetches for 20 bogus logins"


@test("T26", "JWKS cache shared across connections: 20 valid logins", "LOW")
def _():
    http("/control", {"reset_stats": True})
    for _ in range(20):
        c = oauth(mint()[0])
        c.close()
    n = http("/stats")["certs"]
    return ("FAIL" if n > 5 else "PASS"), f"{n} JWKS fetches for 20 valid logins"


@test("T27", "log injection via attacker-controlled kid (newline) impossible", "LOW")
def _():
    marker = f"FORGED-{time.time_ns()}"
    tok = mint(_header={"kid": f"x'\n2026-01-01 00:00:00 UTC [1] LOG:  {marker}"})[0]
    try_login(tok)
    time.sleep(0.3)
    forged = any(line.startswith("2026-01-01") and marker in line
                 for line in server_log().splitlines())
    return ("FAIL" if forged else "PASS"), ("forged log line written" if forged else "no forged line")


@test("T28", "ODD alg header 'RSfoo' / 'RS256 ' does not crash or pass", "LOW")
def _():
    for alg in ["RSfoo", "RS256 ", "rs256"]:
        tok = mint(_header={"kid": "kid-main"})[0]
        h, p, s = tok.split(".")
        import base64
        hdr = base64.urlsafe_b64encode(json.dumps({"alg": alg, "kid": "kid-main"}).encode()).rstrip(b"=").decode()
        c, e = try_login(f"{hdr}.{p}.{s}")
        if c:
            return "FAIL", f"accepted alg={alg!r}"
    admin("select 1")
    return "PASS", "rejected"


# ---- tests that only make sense for the hardened build ------------------
if args.fixed:
    @test("T29", "hardened: superuser role refused via OAuth even if identity matches", "HIGH")
    def _():
        tok, _ = mint(preferred_username="postgres", sub="uuid-mallory")
        return expect_reject(tok, role="postgres")

    @test("T30", "hardened: delegate mode maps identity == role (alice -> alice ok)", "FUNC")
    def _():
        c = oauth(mint()[0], role="alice", db="deleg")
        v = c.scalar("select current_user || ' ' || system_user || ' ' || "
                     "current_setting('oauth_keycloak.session_groups_json', true)")
        c.close()
        return "PASS", v

    @test("T31", "hardened: oauth_keycloak.authenticated reflects OAuth vs password session", "FUNC")
    def _():
        c = oauth(mint()[0])
        a = c.scalar("select current_setting('oauth_keycloak.authenticated', true)")
        c.close()
        c = Conn("127.0.0.1", args.port, "mallory", "pwdb", password="mallory")
        b = c.scalar("select current_setting('oauth_keycloak.authenticated', true)")
        c.close()
        ok = a == "on" and b in (None, "", "off")
        return ("PASS" if ok else "FAIL"), f"oauth={a!r} password={b!r}"

    @test("T32", "hardened: export_claims exposes 'department' as JSON (needs export_claims='department,groups')", "FUNC")
    def _():
        c = oauth(mint(department="finance", groups=["/sales,/x", "/y"])[0])
        r = c.query("select current_setting('oauth_keycloak.session_claims')::jsonb ->> 'department', "
                    "current_setting('oauth_keycloak.session_groups_json')::jsonb ? '/sales,/x', "
                    "current_setting('oauth_keycloak.session_groups')")[0]
        c.close()
        ok = r[0] == "finance" and r[1] == "t" and r[2] == "/y"
        return ("PASS" if ok else "FAIL"), str(r)


# ---------------------------------------------------------------- runner
def main():
    only = set(args.only.split(",")) if args.only else None
    print(f"server: {admin('select version()')}")
    fails = 0
    for tid, title, sev, fn in TESTS:
        if only and tid not in only:
            continue
        try:
            res, detail = fn()
        except Exception as e:  # noqa: BLE001
            res, detail = "ERROR", f"{type(e).__name__}: {e}"
        tag = sev if res in ("FAIL", "WARN", "ERROR") else ""
        print(f"{tid} {res:5} {tag:8} {title}\n            -> {detail}", flush=True)
        RESULTS.append((tid, res))
        fails += res in ("FAIL", "ERROR")
    print("\nsummary:", {r: sum(1 for _, x in RESULTS if x == r) for r in ("PASS", "FAIL", "WARN", "ERROR")})
    sys.exit(1 if fails else 0)


main()
