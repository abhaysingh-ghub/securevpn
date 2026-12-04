\set app_password `cat /run/secrets/postgres_app_password`
\set controller_password `cat /run/secrets/postgres_controller_password`
CREATE ROLE zvpn_app LOGIN PASSWORD :'app_password';
CREATE ROLE zvpn_controller LOGIN PASSWORD :'controller_password';
CREATE ROLE zvpn_metrics NOLOGIN;
