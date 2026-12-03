-- complain if script is sourced in psql, rather than via CREATE EXTENSION
\echo Use "ALTER EXTENSION pg_tde UPDATE TO 'next'" to load this file. \quit

CREATE FUNCTION pg_tde_relation_cipher(relation REGCLASS)
RETURNS TEXT
STRICT
LANGUAGE C
AS 'MODULE_PATHNAME';

CREATE FUNCTION pg_tde_set_key_using_database_key_provider(provider_name text)
RETURNS void
LANGUAGE sql
RETURN pg_tde_set_key_using_database_key_provider(NULL, provider_name);

CREATE FUNCTION pg_tde_set_key_using_global_key_provider(provider_name text)
RETURNS void
LANGUAGE sql
RETURN pg_tde_set_key_using_global_key_provider(NULL, provider_name);

CREATE FUNCTION pg_tde_set_server_key_using_global_key_provider(provider_name text)
RETURNS void
LANGUAGE sql
RETURN pg_tde_set_server_key_using_global_key_provider(NULL, provider_name);

CREATE FUNCTION pg_tde_set_default_key_using_global_key_provider(provider_name text)
RETURNS void
LANGUAGE sql
RETURN pg_tde_set_default_key_using_global_key_provider(NULL, provider_name);
