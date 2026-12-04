# Black-box security tests

These tests run attacks against a live PostgreSQL cluster that uses `pg_oauth_keycloak`. A mock Keycloak stands in for the real one and serves JWKS and introspection; it can also mint any token you ask for, including malicious ones.

| file | purpose |
|---|---|
| `mock_idp.py` | Keycloak look-alike on `127.0.0.1:18080`. It counts requests, can revoke tokens, and can simulate outages. |
| `pgwire.py` | Minimal Postgres wire client. It speaks SASL `OAUTHBEARER` and sends any raw token, including tokens libpq would refuse. |
| `setup_cluster.sh` | Creates a throw-away cluster with three databases: `plain` (OAuth), `deleg` (`delegate_ident_mapping=1`) and `pwdb` (password). |
| `run_security_tests.py` | The test cases (T01–T32). Each one prints PASS, FAIL or WARN against the *secure* expectation. |

```bash
# from the repository root; the test cluster is temporary (ports 18080 and 55432)
make
sudo make install            # only if pkglibdir is not writable for you
make test-security PG_BINDIR=/usr/lib/postgresql/18/bin
```

To run the steps by hand:

```bash
python3 test/security/mock_idp.py &
EXTRA_CONF="shared_preload_libraries = 'pg_oauth_keycloak'
oauth_keycloak.export_claims = 'department,groups'" \
  test/security/setup_cluster.sh /usr/lib/postgresql/18/bin ./pg_oauth_keycloak.so /tmp/pgtest 55432
python3 test/security/run_security_tests.py --port 55432 --sock /tmp/pgsock.55432 --fixed
```

Leave out `--fixed` when testing the original module, because T29–T32 need options that only the hardened build has.

Results from 2026-12-04:

| build | PG 18.7 | PG 19.0 |
|---|---|---|
| original | 17 pass, 8 fail, 2 warn | 18 pass, 8 fail, 2 warn |
| hardened, preloaded | 32 / 32 pass | 32 / 32 pass |
