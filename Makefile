# pg_oauth_keycloak — OAuth validator module for PostgreSQL 18/19
#
#   make            [PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config]
#   make install
#   make test-security PG_BINDIR=/usr/lib/postgresql/18/bin
#
# Requires: PostgreSQL server headers, libcurl, OpenSSL 3, jansson.

MODULE_big = pg_oauth_keycloak
OBJS       = src/pg_oauth_keycloak.o

PG_CFLAGS  = -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers \
             -Wmissing-prototypes -fstack-protector-strong
SHLIB_LINK = -lcurl -lssl -lcrypto -ljansson

PG_CONFIG ?= pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)

# ----------------------------------------------------------------------
# Black-box security tests against a throw-away cluster (needs python3
# with PyJWT + cryptography, and psql).  Uses ports 18080 and 55432.
# ----------------------------------------------------------------------
PG_BINDIR ?= $(shell $(PG_CONFIG) --bindir)
TEST_DIR  ?= $(CURDIR)/tmp_check
TEST_PORT ?= 55432

.PHONY: test-security
test-security: all
	@rm -rf $(TEST_DIR); mkdir -p $(TEST_DIR)
	@python3 test/security/mock_idp.py > $(TEST_DIR)/idp.log 2>&1 & echo $$! > $(TEST_DIR)/idp.pid; sleep 1
	@EXTRA_CONF="shared_preload_libraries = 'pg_oauth_keycloak'\noauth_keycloak.export_claims = 'department,groups'" \
	  SOCKDIR=$(TEST_DIR)/sock test/security/setup_cluster.sh $(PG_BINDIR) $(CURDIR)/pg_oauth_keycloak.so $(TEST_DIR)/data $(TEST_PORT) \
	  && python3 test/security/run_security_tests.py --port $(TEST_PORT) --sock $(TEST_DIR)/sock --fixed; \
	  rc=$$?; $(PG_BINDIR)/pg_ctl -D $(TEST_DIR)/data -m fast stop >/dev/null 2>&1; kill $$(cat $(TEST_DIR)/idp.pid); exit $$rc

EXTRA_CLEAN = tmp_check
