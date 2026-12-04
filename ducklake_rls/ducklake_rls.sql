-- ============================================================================
-- ducklake_rls.sql — tag-driven visibility for a DuckLake catalog in PostgreSQL
--
-- Tested: PostgreSQL 18.7 / 19.0, DuckDB 1.5.6 (DuckLake spec 1.0)
--
-- Prerequisites
--   * pg_oauth_keycloak (hardened build) as oauth validator AND in
--     shared_preload_libraries; readers log in via OAuth.
--   * the DuckLake catalog lives in schema "public" of this database and is
--     owned by :catalog_owner (the role DuckDB writers / admins use).
--   * readers are members of :reader_role and ATTACH ... (READ_ONLY).
--
-- Model
--   Classification tags are ordinary DuckLake tags whose key is listed in
--   __security.controlled_keys:
--      ducklake_tag        (object_id = schema_id | table_id | view_id, key, value)
--      ducklake_column_tag (table_id, column_id, key, value)
--   __security.grants (principal_type, principal, tag_key, tag_value):
--      principal_type ∈ user | group | role | department, taken from the
--      validator-written session GUCs (groups_json, roles_json,
--      session_claims->department) and system_user.
--
--   An object / column is visible when EVERY controlled tag on it is matched
--   by a grant to one of the session's principals.  Untagged = visible.
--   Tags are evaluated across ALL snapshots (begin/end ignored), so time
--   travel to before an object was classified cannot reveal it.
--
--   Principals exist only when system_user starts with 'oauth:' — a
--   password/peer/cert session cannot forge that, even if it could set the
--   GUCs.
--
-- Why controlled tags are hidden from EVERY DuckDB session (FORCE RLS):
--   DuckDB 1.5.6's ducklake extension refuses to load a catalog that contains
--   non-'comment' column tags ("Only comment tags are supported for columns
--   currently") — also for the catalog owner.  So the classification rows
--   are only visible to the BYPASSRLS role that owns the predicate functions.
--   Use __security.tag_object() / __security.tag_column() to classify.
--
-- Run as superuser in the DuckLake catalog database:
--   psql -d lake -v catalog_owner=lake_owner -v reader_role=lake_reader -f ducklake_rls.sql
-- ============================================================================
\set ON_ERROR_STOP on
SET client_min_messages = warning;
BEGIN;

SELECT format('CREATE ROLE %I NOLOGIN', :'reader_role')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'reader_role') \gexec
-- owns everything in __security; BYPASSRLS so the predicates see all tags
SELECT 'CREATE ROLE __security_admin NOLOGIN BYPASSRLS'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '__security_admin') \gexec

CREATE SCHEMA IF NOT EXISTS __security AUTHORIZATION __security_admin;
REVOKE ALL ON SCHEMA __security FROM PUBLIC;
GRANT USAGE ON SCHEMA __security TO :"reader_role", :"catalog_owner";

GRANT USAGE ON SCHEMA public TO __security_admin, :"reader_role";
GRANT SELECT ON ALL TABLES IN SCHEMA public TO __security_admin;
GRANT INSERT, DELETE ON public.ducklake_tag, public.ducklake_column_tag TO __security_admin;
ALTER DEFAULT PRIVILEGES FOR ROLE :"catalog_owner" IN SCHEMA public
    GRANT SELECT ON TABLES TO __security_admin;

SET LOCAL ROLE __security_admin;

CREATE TABLE IF NOT EXISTS __security.controlled_keys (
    key text PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS __security.grants (
    principal_type text NOT NULL CHECK (principal_type IN ('user','group','role','department')),
    principal      text NOT NULL,
    tag_key        text NOT NULL REFERENCES __security.controlled_keys(key),
    tag_value      text NOT NULL,
    PRIMARY KEY (principal_type, principal, tag_key, tag_value)
);
REVOKE ALL ON __security.controlled_keys, __security.grants FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON __security.controlled_keys, __security.grants
    TO :"catalog_owner";

SELECT format('CREATE OR REPLACE FUNCTION __security.reader_role() RETURNS name '
              'LANGUAGE sql IMMUTABLE AS %L', format('SELECT %L::name', :'reader_role')) \gexec
SELECT format('CREATE OR REPLACE FUNCTION __security.catalog_owner() RETURNS name '
              'LANGUAGE sql IMMUTABLE AS %L', format('SELECT %L::name', :'catalog_owner')) \gexec

-- ---------------------------------------------------------------------------
-- Session principals (from pg_oauth_keycloak GUCs)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION __security.jsonb_setting(name text, dflt jsonb)
RETURNS jsonb LANGUAGE sql STABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(nullif(current_setting(name, true), '')::jsonb, dflt)
$$;

CREATE OR REPLACE FUNCTION __security.my_principals()
RETURNS TABLE (ptype text, pname text)
LANGUAGE sql STABLE PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    WITH dept AS (SELECT __security.jsonb_setting('oauth_keycloak.session_claims', '{}') -> 'department' AS d)
    SELECT p.* FROM (
        SELECT 'user'::text, substr(system_user, 7)
        UNION ALL
        SELECT 'group', g FROM jsonb_array_elements_text(
            __security.jsonb_setting('oauth_keycloak.session_groups_json', '[]')) g
        UNION ALL
        SELECT 'role', r FROM jsonb_array_elements_text(
            __security.jsonb_setting('oauth_keycloak.session_roles_json', '[]')) r
        UNION ALL
        SELECT 'department', x FROM dept,
            LATERAL jsonb_array_elements_text(
                CASE jsonb_typeof(d) WHEN 'array'  THEN d
                                     WHEN 'string' THEN jsonb_build_array(d)
                                     ELSE '[]' END) x
    ) p
    WHERE system_user LIKE 'oauth:%'
      AND current_setting('oauth_keycloak.authenticated', true) = 'on'
$$;

CREATE OR REPLACE FUNCTION __security.is_controlled(k text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM __security.controlled_keys WHERE key = k)
$$;

CREATE OR REPLACE FUNCTION __security.tag_granted(k text, v text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM __security.grants g
                   JOIN __security.my_principals() p
                     ON g.principal_type = p.ptype AND g.principal = p.pname
                   WHERE g.tag_key = k AND g.tag_value = v)
$$;

-- ---------------------------------------------------------------------------
-- Visibility predicates
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION __security.object_visible(oid_ bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT NOT EXISTS (
        SELECT 1 FROM public.ducklake_tag t
        JOIN __security.controlled_keys ck ON ck.key = t.key
        WHERE t.object_id = oid_ AND NOT __security.tag_granted(t.key, t.value))
$$;

CREATE OR REPLACE FUNCTION __security.table_visible(tid bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT __security.object_visible(tid)
       AND NOT EXISTS (SELECT 1 FROM public.ducklake_table t
                       WHERE t.table_id = tid AND NOT __security.object_visible(t.schema_id))
$$;

CREATE OR REPLACE FUNCTION __security.view_visible(vid bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT __security.object_visible(vid)
       AND NOT EXISTS (SELECT 1 FROM public.ducklake_view v
                       WHERE v.view_id = vid AND NOT __security.object_visible(v.schema_id))
$$;

CREATE OR REPLACE FUNCTION __security.any_object_visible(oid_ bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE
        WHEN EXISTS (SELECT 1 FROM public.ducklake_table WHERE table_id = oid_) THEN __security.table_visible(oid_)
        WHEN EXISTS (SELECT 1 FROM public.ducklake_view  WHERE view_id  = oid_) THEN __security.view_visible(oid_)
        ELSE __security.object_visible(oid_)
    END
$$;

-- column and all its ancestors (STRUCT/LIST children) visible?
CREATE OR REPLACE FUNCTION __security.column_visible(tid bigint, cid bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    WITH RECURSIVE chain(column_id) AS (
        SELECT cid
        UNION
        SELECT c.parent_column FROM public.ducklake_column c
        JOIN chain ON c.table_id = tid AND c.column_id = chain.column_id
        WHERE c.parent_column IS NOT NULL
    )
    SELECT NOT EXISTS (
        SELECT 1 FROM public.ducklake_column_tag t
        JOIN __security.controlled_keys ck ON ck.key = t.key
        JOIN chain ON chain.column_id = t.column_id
        WHERE t.table_id = tid AND NOT __security.tag_granted(t.key, t.value))
$$;

-- table visible with ALL its columns?  (gate for inlined row data)
CREATE OR REPLACE FUNCTION __security.table_fully_visible(tid bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT __security.table_visible(tid)
       AND NOT EXISTS (SELECT 1 FROM public.ducklake_column_tag t
                       JOIN __security.controlled_keys ck ON ck.key = t.key
                       WHERE t.table_id = tid AND NOT __security.tag_granted(t.key, t.value))
$$;

-- ---------------------------------------------------------------------------
-- Classification helpers (by name; current snapshot)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION __security.tag_object(p_schema text, p_object text, p_key text, p_value text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    sid bigint; oid_ bigint;
BEGIN
    IF NOT __security.is_controlled(p_key) THEN
        RAISE EXCEPTION 'tag key % is not in __security.controlled_keys', p_key;
    END IF;
    SELECT schema_id INTO sid FROM public.ducklake_schema
     WHERE schema_name = p_schema AND end_snapshot IS NULL;
    IF sid IS NULL THEN RAISE EXCEPTION 'schema % not found', p_schema; END IF;
    IF p_object IS NULL THEN
        oid_ := sid;
    ELSE
        SELECT table_id INTO oid_ FROM public.ducklake_table
         WHERE schema_id = sid AND table_name = p_object AND end_snapshot IS NULL;
        IF oid_ IS NULL THEN
            SELECT view_id INTO oid_ FROM public.ducklake_view
             WHERE schema_id = sid AND view_name = p_object AND end_snapshot IS NULL;
        END IF;
        IF oid_ IS NULL THEN RAISE EXCEPTION 'object %.% not found', p_schema, p_object; END IF;
    END IF;
    INSERT INTO public.ducklake_tag (object_id, begin_snapshot, end_snapshot, key, value)
    VALUES (oid_, (SELECT max(snapshot_id) FROM public.ducklake_snapshot), NULL, p_key, p_value);
END $$;

CREATE OR REPLACE FUNCTION __security.tag_column(p_schema text, p_table text, p_column text,
                                                p_key text, p_value text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    tid bigint; cid bigint;
BEGIN
    IF NOT __security.is_controlled(p_key) THEN
        RAISE EXCEPTION 'tag key % is not in __security.controlled_keys', p_key;
    END IF;
    SELECT t.table_id, c.column_id INTO tid, cid
      FROM public.ducklake_schema s
      JOIN public.ducklake_table t  ON t.schema_id = s.schema_id AND t.end_snapshot IS NULL
      JOIN public.ducklake_column c ON c.table_id = t.table_id AND c.end_snapshot IS NULL
     WHERE s.schema_name = p_schema AND s.end_snapshot IS NULL
       AND t.table_name = p_table AND c.column_name = p_column AND c.parent_column IS NULL;
    IF cid IS NULL THEN RAISE EXCEPTION 'column %.%.% not found', p_schema, p_table, p_column; END IF;
    INSERT INTO public.ducklake_column_tag (table_id, column_id, begin_snapshot, end_snapshot, key, value)
    VALUES (tid, cid, (SELECT max(snapshot_id) FROM public.ducklake_snapshot), NULL, p_key, p_value);
END $$;

CREATE OR REPLACE FUNCTION __security.untag(p_key text, p_value text)
RETURNS bigint LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    WITH a AS (DELETE FROM public.ducklake_tag WHERE key = p_key AND value = p_value RETURNING 1),
         b AS (DELETE FROM public.ducklake_column_tag WHERE key = p_key AND value = p_value RETURNING 1)
    SELECT (SELECT count(*) FROM a) + (SELECT count(*) FROM b)
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA __security FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA __security TO :"reader_role", :"catalog_owner";
REVOKE EXECUTE ON FUNCTION __security.tag_object(text,text,text,text),
                           __security.tag_column(text,text,text,text,text),
                           __security.untag(text,text) FROM :"reader_role";
RESET ROLE;

-- ---------------------------------------------------------------------------
-- Policies on every DuckLake catalog table (owned by the superuser)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION __security.apply_policy(tbl regclass)
RETURNS void LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $fn$
DECLARE
    rel    text := (SELECT relname FROM pg_class WHERE oid = tbl);
    cols   text[] := (SELECT array_agg(attname::text) FROM pg_attribute
                      WHERE attrelid = tbl AND attnum > 0 AND NOT attisdropped);
    reader name := __security.reader_role();
    owner_ name := __security.catalog_owner();
    pred   text;
BEGIN
    pred := CASE
        WHEN rel = 'ducklake_schema'           THEN '__security.object_visible(schema_id)'
        WHEN rel = 'ducklake_view'             THEN '__security.view_visible(view_id)'
        WHEN rel = 'ducklake_table'            THEN '__security.table_visible(table_id)'
        WHEN rel = 'ducklake_tag'              THEN 'NOT __security.is_controlled(key) AND __security.any_object_visible(object_id)'
        WHEN rel = 'ducklake_column_tag'       THEN 'NOT __security.is_controlled(key) AND __security.table_visible(table_id) AND __security.column_visible(table_id, column_id)'
        WHEN rel = 'ducklake_metadata'         THEN 'scope_id IS NULL OR __security.any_object_visible(scope_id)'
        WHEN rel = 'ducklake_macro'            THEN '__security.object_visible(schema_id) AND __security.object_visible(macro_id)'
        -- free-text change log names every table ever created
        WHEN rel = 'ducklake_snapshot_changes' THEN 'false'
        -- actual row data: only if every column of the table is visible
        WHEN rel LIKE 'ducklake_inlined_data_%' AND rel <> 'ducklake_inlined_data_tables'
             THEN format('__security.table_fully_visible(%s)',
                         (regexp_match(rel, '^ducklake_inlined_data_(\d+)_\d+$'))[1])
        WHEN cols @> ARRAY['table_id','column_id'] THEN '__security.table_visible(table_id) AND __security.column_visible(table_id, column_id)'
        WHEN cols @> ARRAY['table_id']             THEN '__security.table_visible(table_id)'
        WHEN rel IN ('ducklake_snapshot', 'ducklake_name_mapping',
                     'ducklake_macro_impl', 'ducklake_macro_parameters') THEN 'true'
        -- files_scheduled_for_deletion (paths of hidden tables) and any
        -- catalog table a future DuckLake version adds: deny until reviewed
        ELSE 'false'
    END;
    pred := coalesce(pred, 'false');   -- unparseable inlined table name

    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS ducklake_read ON %s', tbl);
    EXECUTE format('CREATE POLICY ducklake_read ON %s FOR SELECT TO %I USING (%s)', tbl, reader, pred);
    EXECUTE format('GRANT SELECT ON %s TO %I', tbl, reader);

    IF rel IN ('ducklake_tag', 'ducklake_column_tag') THEN
        -- the owner's DuckDB sessions must not see classification tags either
        EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS ducklake_owner ON %s', tbl);
        EXECUTE format('CREATE POLICY ducklake_owner ON %s FOR ALL TO %I '
                       'USING (NOT __security.is_controlled(key)) '
                       'WITH CHECK (NOT __security.is_controlled(key))', tbl, owner_);
    END IF;
END
$fn$;
REVOKE ALL ON FUNCTION __security.apply_policy(regclass) FROM PUBLIC;

SELECT count(__security.apply_policy(c.oid)) AS tables_secured
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname LIKE 'ducklake\_%';

-- ---------------------------------------------------------------------------
-- DuckDB creates ducklake_inlined_data_<table>_<version> (and possibly other
-- catalog tables after upgrades) on the fly: secure them on creation.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION __security.on_ddl()
RETURNS event_trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $fn$
DECLARE r record;
BEGIN
    FOR r IN SELECT objid FROM pg_event_trigger_ddl_commands()
             WHERE command_tag = 'CREATE TABLE' AND schema_name = 'public'
    LOOP
        IF (SELECT relname FROM pg_class WHERE oid = r.objid) LIKE 'ducklake\_%' THEN
            PERFORM __security.apply_policy(r.objid::regclass);
        END IF;
    END LOOP;
END
$fn$;
REVOKE ALL ON FUNCTION __security.on_ddl() FROM PUBLIC;

DROP EVENT TRIGGER IF EXISTS ducklake_rls_new_tables;
CREATE EVENT TRIGGER ducklake_rls_new_tables ON ddl_command_end
    WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION __security.on_ddl();

COMMIT;
