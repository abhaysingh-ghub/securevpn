#!/bin/sh
set -eu
export PGPASSWORD=$(cat /run/secrets/postgres_admin_password)
db() { psql -X -h postgres -U zvpn_dbadmin -d zerohackvpn -v ON_ERROR_STOP=1 "$@"; }
schema_ready=$(db -Atc "SELECT to_regclass('zvpn.schema_migrations') IS NOT NULL AND to_regclass('zvpn.console_users') IS NOT NULL")
if [ "$schema_ready" = t ]; then
    schema_version=$(db -Atc "SELECT count(*) FROM zvpn.schema_migrations WHERE version='package-0.1.0'")
    test "$schema_version" = 1
    echo 'SecureVPN database already initialized.'
    exit 0
fi
if [ "${1:-}" = --check ]; then exit 3; fi
test -s /run/bootstrap/install.json
db --single-transaction -f /package/00-roles.sql -f /package/10-schema.sql -f /package/20-seed.sql
