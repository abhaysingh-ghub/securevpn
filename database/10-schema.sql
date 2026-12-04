--
-- PostgreSQL database dump
--

\restrict HubMOSO8WZUdYaUr6aPVN4R4TXsVcYb3lH9FL0Gb1ypc7p0i1iYwehcVKfYfr4D

-- Dumped from database version 18.6 (Debian 18.6-1.pgdg12+2)
-- Dumped by pg_dump version 18.6 (Debian 18.6-1.pgdg12+2)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: zvpn; Type: SCHEMA; Schema: -; Owner: -
--

CREATE SCHEMA zvpn;


--
-- Name: set_updated_at(); Type: FUNCTION; Schema: zvpn; Owner: -
--

CREATE FUNCTION zvpn.set_updated_at() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$;


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: access_disable_notifications; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.access_disable_notifications (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    vpn_user_id uuid NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    disable_job_id uuid NOT NULL,
    actor_id uuid,
    recipient character varying(254),
    status character varying(24) DEFAULT 'queued'::character varying NOT NULL,
    detail character varying(300),
    available_at timestamp with time zone DEFAULT now() NOT NULL,
    submitted_at timestamp with time zone,
    accepted_at timestamp with time zone,
    provider_request_id character varying(128),
    attempts integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT access_disable_notifications_attempts_check CHECK ((attempts >= 0)),
    CONSTRAINT access_disable_notifications_status_check CHECK (((status)::text = ANY ((ARRAY['queued'::character varying, 'sending'::character varying, 'accepted'::character varying, 'failed'::character varying, 'skipped'::character varying, 'cancelled'::character varying, 'needs_review'::character varying])::text[])))
);


--
-- Name: access_expiry_reminders; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.access_expiry_reminders (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    vpn_user_id uuid NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    due_at timestamp with time zone NOT NULL,
    scheduled_at timestamp with time zone NOT NULL,
    actor_id uuid,
    recipient character varying(254),
    status character varying(24) DEFAULT 'scheduled'::character varying NOT NULL,
    detail character varying(300),
    available_at timestamp with time zone NOT NULL,
    submitted_at timestamp with time zone,
    accepted_at timestamp with time zone,
    provider_request_id character varying(128),
    attempts integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    reminder_kind character varying(16) DEFAULT 'hourly'::character varying NOT NULL,
    CONSTRAINT access_expiry_reminders_attempts_check CHECK ((attempts >= 0)),
    CONSTRAINT access_expiry_reminders_status_check CHECK (((status)::text = ANY ((ARRAY['scheduled'::character varying, 'queued'::character varying, 'sending'::character varying, 'accepted'::character varying, 'failed'::character varying, 'skipped'::character varying, 'cancelled'::character varying, 'needs_review'::character varying])::text[]))),
    CONSTRAINT expiry_reminder_kind_check CHECK (((reminder_kind)::text = ANY ((ARRAY['hourly'::character varying, 'quarterly'::character varying])::text[]))),
    CONSTRAINT expiry_reminder_schedule_check CHECK (((((reminder_kind)::text = 'hourly'::text) AND (due_at = (expires_at - '01:00:00'::interval))) OR (((reminder_kind)::text = 'quarterly'::text) AND (due_at < expires_at) AND (((due_at AT TIME ZONE 'Asia/Kolkata'::text))::time without time zone = ANY (ARRAY['10:00:00'::time without time zone, '16:00:00'::time without time zone])) AND (((due_at AT TIME ZONE 'Asia/Kolkata'::text))::date >= (((expires_at AT TIME ZONE 'Asia/Kolkata'::text))::date - 14)))))
);


--
-- Name: access_extension_confirmations; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.access_extension_confirmations (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    vpn_user_id uuid NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    actor_id uuid,
    recipient character varying(254),
    status character varying(24) DEFAULT 'queued'::character varying NOT NULL,
    detail character varying(300),
    available_at timestamp with time zone DEFAULT now() NOT NULL,
    submitted_at timestamp with time zone,
    accepted_at timestamp with time zone,
    provider_request_id character varying(128),
    attempts integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT access_extension_confirmations_attempts_check CHECK ((attempts >= 0)),
    CONSTRAINT access_extension_confirmations_status_check CHECK (((status)::text = ANY ((ARRAY['queued'::character varying, 'sending'::character varying, 'accepted'::character varying, 'failed'::character varying, 'skipped'::character varying, 'cancelled'::character varying, 'needs_review'::character varying])::text[])))
);


--
-- Name: access_policies; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.access_policies (
    id uuid DEFAULT uuidv7() NOT NULL,
    peer_id uuid NOT NULL,
    policy_name character varying(128) NOT NULL,
    tunnel_mode character varying(30) NOT NULL,
    default_action character varying(10) NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT access_policies_default_action_check CHECK (((default_action)::text = ANY ((ARRAY['allow'::character varying, 'drop'::character varying])::text[]))),
    CONSTRAINT access_policies_tunnel_mode_check CHECK (((tunnel_mode)::text = ANY ((ARRAY['split'::character varying, 'full'::character varying, 'restricted_full'::character varying])::text[])))
);


--
-- Name: after_hours_alert_mail; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.after_hours_alert_mail (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    vpn_user_id uuid NOT NULL,
    enabled_at timestamp with time zone NOT NULL,
    connection_number integer NOT NULL,
    event_kind text NOT NULL,
    display_name text NOT NULL,
    connected_at timestamp with time zone NOT NULL,
    last_activity_at timestamp with time zone NOT NULL,
    status text DEFAULT 'queued'::text NOT NULL,
    available_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    submitted_at timestamp with time zone,
    provider_request_id text,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    network_context jsonb DEFAULT '{}'::jsonb NOT NULL,
    digest_date date,
    CONSTRAINT after_hours_alert_mail_connection_number_check CHECK ((connection_number > 0)),
    CONSTRAINT after_hours_alert_mail_event_kind_check CHECK ((event_kind = ANY (ARRAY['active'::text, 'inactive'::text]))),
    CONSTRAINT after_hours_alert_mail_status_check CHECK ((status = ANY (ARRAY['queued'::text, 'sending'::text, 'accepted'::text, 'failed'::text, 'cancelled'::text, 'needs_review'::text])))
);


--
-- Name: after_hours_alert_state; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.after_hours_alert_state (
    vpn_user_id uuid NOT NULL,
    peer_id uuid NOT NULL,
    enabled_at timestamp with time zone NOT NULL,
    collected_at timestamp with time zone NOT NULL,
    handshake_at timestamp with time zone,
    rx_bytes bigint,
    last_activity_at timestamp with time zone,
    connection_number integer,
    network_context jsonb DEFAULT '{}'::jsonb NOT NULL
);


--
-- Name: after_hours_digest_mail; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.after_hours_digest_mail (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    vpn_user_id uuid NOT NULL,
    window_date date,
    enabled_at timestamp with time zone,
    status text DEFAULT 'queued'::text NOT NULL,
    available_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    submitted_at timestamp with time zone,
    provider_request_id text,
    CONSTRAINT after_hours_digest_mail_check CHECK (((window_date IS NULL) = (enabled_at IS NULL))),
    CONSTRAINT after_hours_digest_mail_status_check CHECK ((status = ANY (ARRAY['queued'::text, 'sending'::text, 'accepted'::text, 'failed'::text, 'cancelled'::text, 'needs_review'::text])))
);


--
-- Name: audit_events; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.audit_events (
    id uuid DEFAULT uuidv7() NOT NULL,
    actor_console_user_id uuid,
    actor_type character varying(20) NOT NULL,
    action character varying(150) NOT NULL,
    resource_type character varying(100),
    resource_id uuid,
    request_id uuid,
    source_ip inet,
    result character varying(20) NOT NULL,
    old_values jsonb,
    new_values jsonb,
    details jsonb,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT audit_events_actor_type_check CHECK (((actor_type)::text = ANY ((ARRAY['console'::character varying, 'system'::character varying, 'controller'::character varying])::text[]))),
    CONSTRAINT audit_events_result_check CHECK (((result)::text = ANY ((ARRAY['success'::character varying, 'failure'::character varying, 'denied'::character varying])::text[])))
);


--
-- Name: bandwidth_samples; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.bandwidth_samples (
    peer_id uuid NOT NULL,
    collected_at timestamp with time zone NOT NULL,
    rx_bytes_total bigint NOT NULL,
    tx_bytes_total bigint NOT NULL,
    rx_bytes_delta bigint DEFAULT 0 NOT NULL,
    tx_bytes_delta bigint DEFAULT 0 NOT NULL,
    CONSTRAINT bandwidth_samples_rx_bytes_delta_check CHECK ((rx_bytes_delta >= 0)),
    CONSTRAINT bandwidth_samples_rx_bytes_total_check CHECK ((rx_bytes_total >= 0)),
    CONSTRAINT bandwidth_samples_tx_bytes_delta_check CHECK ((tx_bytes_delta >= 0)),
    CONSTRAINT bandwidth_samples_tx_bytes_total_check CHECK ((tx_bytes_total >= 0))
);


--
-- Name: bulk_config_archive; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.bulk_config_archive (
    row_id uuid NOT NULL,
    batch_id uuid NOT NULL,
    user_id uuid NOT NULL,
    peer_id uuid NOT NULL,
    credential_id uuid NOT NULL,
    credential_version integer NOT NULL,
    encrypted_config bytea NOT NULL,
    nonce bytea NOT NULL,
    archived_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: bulk_csv_batches; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.bulk_csv_batches (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    actor_id uuid NOT NULL,
    filename character varying(200) NOT NULL,
    file_sha256 character(64) NOT NULL,
    original_csv bytea NOT NULL,
    total integer NOT NULL,
    action character varying(10),
    status character varying(30) DEFAULT 'validated'::character varying NOT NULL,
    send_mail boolean DEFAULT false NOT NULL,
    mail_paused boolean DEFAULT false NOT NULL,
    delete_operation_id uuid,
    detail character varying(500),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT bulk_csv_batches_action_check CHECK (((action)::text = ANY ((ARRAY['create'::character varying, 'delete'::character varying])::text[]))),
    CONSTRAINT bulk_csv_batches_total_check CHECK (((total >= 1) AND (total <= 5000)))
);


--
-- Name: bulk_csv_rows; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.bulk_csv_rows (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    batch_id uuid NOT NULL,
    row_number integer NOT NULL,
    original_fields jsonb NOT NULL,
    payload jsonb NOT NULL,
    username character varying(64) NOT NULL,
    ip_address inet NOT NULL,
    user_id uuid,
    provision_job_id uuid,
    state character varying(24) DEFAULT 'pending'::character varying NOT NULL,
    error character varying(500)
);


--
-- Name: bulk_operation_items; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.bulk_operation_items (
    id uuid DEFAULT uuidv7() NOT NULL,
    bulk_operation_id uuid NOT NULL,
    vpn_user_id uuid,
    vpn_peer_id uuid,
    controller_job_id uuid,
    username_snapshot character varying(64) NOT NULL,
    status character varying(30) DEFAULT 'pending'::character varying NOT NULL,
    error_message text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    started_at timestamp with time zone,
    completed_at timestamp with time zone,
    CONSTRAINT bulk_operation_items_completed_at_check CHECK (((completed_at IS NULL) OR (completed_at >= created_at))),
    CONSTRAINT bulk_operation_items_started_at_check CHECK (((started_at IS NULL) OR (started_at >= created_at))),
    CONSTRAINT bulk_operation_items_status_check CHECK (((status)::text = ANY ((ARRAY['pending'::character varying, 'queued'::character varying, 'processing'::character varying, 'success'::character varying, 'failed'::character varying, 'skipped'::character varying, 'cancelled'::character varying])::text[])))
);


--
-- Name: bulk_operations; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.bulk_operations (
    id uuid DEFAULT uuidv7() NOT NULL,
    operation_type character varying(30) NOT NULL,
    source_type character varying(30) NOT NULL,
    source_import_id uuid,
    status character varying(30) DEFAULT 'queued'::character varying NOT NULL,
    total_items integer NOT NULL,
    failure_reason text,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    started_at timestamp with time zone,
    completed_at timestamp with time zone,
    CONSTRAINT bulk_operations_completed_at_check CHECK (((completed_at IS NULL) OR (completed_at >= created_at))),
    CONSTRAINT bulk_operations_operation_type_check CHECK (((operation_type)::text = ANY ((ARRAY['delete'::character varying, 'disable'::character varying, 'enable'::character varying])::text[]))),
    CONSTRAINT bulk_operations_source_check CHECK (((((source_type)::text = 'import_batch'::text) AND (source_import_id IS NOT NULL)) OR (((source_type)::text = 'selected_users'::text) AND (source_import_id IS NULL)))),
    CONSTRAINT bulk_operations_source_type_check CHECK (((source_type)::text = ANY ((ARRAY['import_batch'::character varying, 'selected_users'::character varying])::text[]))),
    CONSTRAINT bulk_operations_started_at_check CHECK (((started_at IS NULL) OR (started_at >= created_at))),
    CONSTRAINT bulk_operations_status_check CHECK (((status)::text = ANY ((ARRAY['queued'::character varying, 'processing'::character varying, 'completed'::character varying, 'partial_failed'::character varying, 'failed'::character varying, 'cancelled'::character varying])::text[]))),
    CONSTRAINT bulk_operations_total_items_check CHECK ((total_items > 0))
);


--
-- Name: bulk_user_import_rows; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.bulk_user_import_rows (
    id uuid DEFAULT uuidv7() NOT NULL,
    import_id uuid NOT NULL,
    csv_row_number integer NOT NULL,
    serial_no integer NOT NULL,
    username character varying(64) NOT NULL,
    ip_address inet NOT NULL,
    actual_username character varying(128) NOT NULL,
    email_id character varying(254) DEFAULT 'NA'::character varying NOT NULL,
    remark text DEFAULT 'NA'::text NOT NULL,
    validation_status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    validation_errors jsonb DEFAULT '[]'::jsonb NOT NULL,
    provisioning_status character varying(30) DEFAULT 'not_started'::character varying NOT NULL,
    vpn_user_id uuid,
    vpn_peer_id uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    ip_allocation_id uuid,
    controller_job_id uuid,
    CONSTRAINT bulk_user_import_rows_actual_username_check CHECK ((btrim((actual_username)::text) <> ''::text)),
    CONSTRAINT bulk_user_import_rows_csv_row_number_check CHECK ((csv_row_number >= 2)),
    CONSTRAINT bulk_user_import_rows_email_check CHECK ((btrim((email_id)::text) <> ''::text)),
    CONSTRAINT bulk_user_import_rows_provisioning_status_check CHECK (((provisioning_status)::text = ANY ((ARRAY['not_started'::character varying, 'queued'::character varying, 'processing'::character varying, 'provisioned'::character varying, 'failed'::character varying])::text[]))),
    CONSTRAINT bulk_user_import_rows_remark_check CHECK ((btrim(remark) <> ''::text)),
    CONSTRAINT bulk_user_import_rows_serial_no_check CHECK ((serial_no > 0)),
    CONSTRAINT bulk_user_import_rows_username_check CHECK ((btrim((username)::text) <> ''::text)),
    CONSTRAINT bulk_user_import_rows_validation_status_check CHECK (((validation_status)::text = ANY ((ARRAY['pending'::character varying, 'valid'::character varying, 'error'::character varying])::text[])))
);


--
-- Name: bulk_user_imports; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.bulk_user_imports (
    id uuid DEFAULT uuidv7() NOT NULL,
    original_filename character varying(255) NOT NULL,
    template_version character varying(20) DEFAULT '1.0'::character varying NOT NULL,
    file_sha256 character(64),
    total_rows integer DEFAULT 0 NOT NULL,
    valid_rows integer DEFAULT 0 NOT NULL,
    error_rows integer DEFAULT 0 NOT NULL,
    status character varying(30) DEFAULT 'uploaded'::character varying NOT NULL,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    validated_at timestamp with time zone,
    queued_at timestamp with time zone,
    completed_at timestamp with time zone,
    failure_reason text,
    CONSTRAINT bulk_user_imports_error_rows_check CHECK ((error_rows >= 0)),
    CONSTRAINT bulk_user_imports_row_counts_check CHECK (((valid_rows + error_rows) <= total_rows)),
    CONSTRAINT bulk_user_imports_sha256_check CHECK (((file_sha256 IS NULL) OR (file_sha256 ~ '^[0-9a-f]{64}$'::text))),
    CONSTRAINT bulk_user_imports_status_check CHECK (((status)::text = ANY ((ARRAY['uploaded'::character varying, 'validating'::character varying, 'validation_failed'::character varying, 'validated'::character varying, 'queued'::character varying, 'processing'::character varying, 'completed'::character varying, 'partial_failed'::character varying, 'failed'::character varying, 'cancelled'::character varying])::text[]))),
    CONSTRAINT bulk_user_imports_total_rows_check CHECK ((total_rows >= 0)),
    CONSTRAINT bulk_user_imports_valid_rows_check CHECK ((valid_rows >= 0))
);


--
-- Name: config_revisions; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.config_revisions (
    id uuid DEFAULT uuidv7() NOT NULL,
    resource_type character varying(50) NOT NULL,
    resource_id uuid NOT NULL,
    revision_number integer NOT NULL,
    desired_config jsonb NOT NULL,
    config_hash text,
    apply_status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    applied_at timestamp with time zone,
    CONSTRAINT config_revisions_apply_status_check CHECK (((apply_status)::text = ANY ((ARRAY['pending'::character varying, 'applied'::character varying, 'failed'::character varying, 'superseded'::character varying])::text[]))),
    CONSTRAINT config_revisions_revision_number_check CHECK ((revision_number > 0))
);


--
-- Name: console_sessions; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.console_sessions (
    id uuid DEFAULT uuidv7() NOT NULL,
    console_user_id uuid NOT NULL,
    session_token_hash bytea NOT NULL,
    csrf_token_hash bytea NOT NULL,
    auth_version integer NOT NULL,
    created_ip inet,
    user_agent text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    idle_expires_at timestamp with time zone NOT NULL,
    absolute_expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    revoke_reason character varying(100),
    CONSTRAINT console_sessions_absolute_expiry_check CHECK ((absolute_expires_at > created_at)),
    CONSTRAINT console_sessions_auth_version_check CHECK ((auth_version > 0)),
    CONSTRAINT console_sessions_csrf_hash_check CHECK ((octet_length(csrf_token_hash) = 32)),
    CONSTRAINT console_sessions_idle_before_absolute_check CHECK ((idle_expires_at <= absolute_expires_at)),
    CONSTRAINT console_sessions_idle_expiry_check CHECK ((idle_expires_at > created_at)),
    CONSTRAINT console_sessions_last_seen_check CHECK ((last_seen_at >= created_at)),
    CONSTRAINT console_sessions_revoked_check CHECK (((revoked_at IS NULL) OR (revoked_at >= created_at))),
    CONSTRAINT console_sessions_token_hash_check CHECK ((octet_length(session_token_hash) = 32))
);


--
-- Name: TABLE console_sessions; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON TABLE zvpn.console_sessions IS 'Server-side opaque authentication sessions for ZerohackVPN console users. Raw session and CSRF tokens are never stored.';


--
-- Name: COLUMN console_sessions.session_token_hash; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.console_sessions.session_token_hash IS 'SHA-256 digest of the 256-bit opaque session token.';


--
-- Name: COLUMN console_sessions.csrf_token_hash; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.console_sessions.csrf_token_hash IS 'SHA-256 digest of the per-session CSRF token.';


--
-- Name: COLUMN console_sessions.auth_version; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.console_sessions.auth_version IS 'Copy of console_users.auth_version at authentication time.';


--
-- Name: COLUMN console_sessions.idle_expires_at; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.console_sessions.idle_expires_at IS 'Sliding session inactivity deadline.';


--
-- Name: COLUMN console_sessions.absolute_expires_at; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.console_sessions.absolute_expires_at IS 'Hard session expiration deadline regardless of activity.';


--
-- Name: console_user_roles; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.console_user_roles (
    console_user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    assigned_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: console_users; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.console_users (
    id uuid DEFAULT uuidv7() NOT NULL,
    username character varying(64) NOT NULL,
    display_name character varying(128) NOT NULL,
    email character varying(254),
    password_hash text NOT NULL,
    status character varying(20) DEFAULT 'active'::character varying NOT NULL,
    mfa_enabled boolean DEFAULT false NOT NULL,
    failed_login_count integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    last_login_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    auth_version integer DEFAULT 1 NOT NULL,
    password_changed_at timestamp with time zone,
    must_change_password boolean DEFAULT true NOT NULL,
    CONSTRAINT console_users_auth_version_check CHECK ((auth_version > 0)),
    CONSTRAINT console_users_failed_login_count_check CHECK ((failed_login_count >= 0)),
    CONSTRAINT console_users_status_check CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'disabled'::character varying, 'locked'::character varying])::text[])))
);


--
-- Name: COLUMN console_users.auth_version; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.console_users.auth_version IS 'Incremented whenever all existing console sessions must become invalid.';


--
-- Name: COLUMN console_users.password_changed_at; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.console_users.password_changed_at IS 'Timestamp of the most recent successful password change.';


--
-- Name: COLUMN console_users.must_change_password; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.console_users.must_change_password IS 'Requires the console user to change a temporary/bootstrap password before normal use.';


--
-- Name: contributors; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.contributors (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    "position" bigint NOT NULL,
    name text NOT NULL,
    initials text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by uuid,
    deleted_at timestamp with time zone,
    deleted_by uuid,
    CONSTRAINT contributors_initials_check CHECK (((length(initials) >= 1) AND (length(initials) <= 4))),
    CONSTRAINT contributors_name_check CHECK ((((length(name) >= 1) AND (length(name) <= 128)) AND (name = btrim(name))))
);


--
-- Name: contributors_position_seq; Type: SEQUENCE; Schema: zvpn; Owner: -
--

ALTER TABLE zvpn.contributors ALTER COLUMN "position" ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME zvpn.contributors_position_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: controller_jobs; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.controller_jobs (
    id uuid DEFAULT uuidv7() NOT NULL,
    job_type character varying(100) NOT NULL,
    resource_type character varying(50),
    resource_id uuid,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    max_attempts integer DEFAULT 3 NOT NULL,
    available_at timestamp with time zone DEFAULT now() NOT NULL,
    started_at timestamp with time zone,
    finished_at timestamp with time zone,
    error_message text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT controller_jobs_attempts_check CHECK ((attempts >= 0)),
    CONSTRAINT controller_jobs_max_attempts_check CHECK ((max_attempts > 0)),
    CONSTRAINT controller_jobs_status_check CHECK (((status)::text = ANY ((ARRAY['pending'::character varying, 'running'::character varying, 'success'::character varying, 'failed'::character varying, 'cancelled'::character varying])::text[])))
);


--
-- Name: health_samples; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.health_samples (
    asset_id uuid NOT NULL,
    collected_at timestamp with time zone NOT NULL,
    status character varying(20) NOT NULL,
    cpu_percent numeric(5,2),
    memory_percent numeric(5,2),
    storage_percent numeric(5,2),
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    CONSTRAINT health_samples_cpu_percent_check CHECK (((cpu_percent IS NULL) OR ((cpu_percent >= (0)::numeric) AND (cpu_percent <= (100)::numeric)))),
    CONSTRAINT health_samples_memory_percent_check CHECK (((memory_percent IS NULL) OR ((memory_percent >= (0)::numeric) AND (memory_percent <= (100)::numeric)))),
    CONSTRAINT health_samples_status_check CHECK (((status)::text = ANY ((ARRAY['healthy'::character varying, 'degraded'::character varying, 'down'::character varying, 'unknown'::character varying])::text[]))),
    CONSTRAINT health_samples_storage_percent_check CHECK (((storage_percent IS NULL) OR ((storage_percent >= (0)::numeric) AND (storage_percent <= (100)::numeric))))
);


--
-- Name: infrastructure_assets; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.infrastructure_assets (
    id uuid DEFAULT uuidv7() NOT NULL,
    asset_type character varying(20) NOT NULL,
    asset_name character varying(128) NOT NULL,
    display_name character varying(128),
    enabled boolean DEFAULT true NOT NULL,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT infrastructure_assets_asset_type_check CHECK (((asset_type)::text = ANY ((ARRAY['esxi'::character varying, 'vm'::character varying, 'container'::character varying])::text[])))
);


--
-- Name: ip_location_cache; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.ip_location_cache (
    ip inet NOT NULL,
    provider text DEFAULT 'GeoJS'::text NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    region text,
    country text,
    country_code text,
    city text,
    organization text,
    asn bigint,
    latitude double precision,
    longitude double precision,
    timezone text,
    accuracy_km integer,
    looked_up_at timestamp with time zone,
    next_lookup_at timestamp with time zone DEFAULT now() NOT NULL,
    last_error text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ip_location_cache_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'ready'::text, 'unavailable'::text, 'not_public'::text])))
);


--
-- Name: ip_pools; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.ip_pools (
    id uuid DEFAULT uuidv7() NOT NULL,
    pool_name character varying(100) NOT NULL,
    vpn_cidr cidr NOT NULL,
    server_ip inet NOT NULL,
    first_assignable inet NOT NULL,
    last_assignable inet NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ip_pools_check CHECK ((server_ip <<= (vpn_cidr)::inet)),
    CONSTRAINT ip_pools_check1 CHECK ((first_assignable <<= (vpn_cidr)::inet)),
    CONSTRAINT ip_pools_check2 CHECK ((last_assignable <<= (vpn_cidr)::inet)),
    CONSTRAINT ip_pools_first_assignable_check CHECK ((family(first_assignable) = 4)),
    CONSTRAINT ip_pools_last_assignable_check CHECK ((family(last_assignable) = 4)),
    CONSTRAINT ip_pools_server_ip_check CHECK ((family(server_ip) = 4))
);


--
-- Name: mail_delivery_jobs; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.mail_delivery_jobs (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    request_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    vpn_user_id uuid NOT NULL,
    creation_job_id uuid,
    credential_id uuid,
    peer_id uuid,
    credential_version integer,
    recipient character varying(254) NOT NULL,
    status character varying(32) DEFAULT 'queued'::character varying NOT NULL,
    detail character varying(300),
    provider_request_id character varying(128),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    bulk_batch_id uuid,
    submitted_at timestamp with time zone,
    available_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT mail_delivery_jobs_status_check CHECK (((status)::text = ANY ((ARRAY['waiting_provisioning'::character varying, 'queued'::character varying, 'sending'::character varying, 'accepted'::character varying, 'failed'::character varying, 'needs_review'::character varying, 'cancelled'::character varying])::text[])))
);


--
-- Name: mail_sender_control; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.mail_sender_control (
    id integer NOT NULL,
    paused_until timestamp with time zone,
    CONSTRAINT mail_sender_control_id_check CHECK ((id = 1))
);


--
-- Name: peer_endpoint_events; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.peer_endpoint_events (
    id bigint NOT NULL,
    peer_id uuid NOT NULL,
    observed_at timestamp with time zone NOT NULL,
    previous_ip inet,
    endpoint_ip inet NOT NULL,
    event_type text NOT NULL,
    CONSTRAINT peer_endpoint_events_event_type_check CHECK ((event_type = ANY (ARRAY['first_observed'::text, 'public_ip_changed'::text])))
);


--
-- Name: peer_endpoint_events_id_seq; Type: SEQUENCE; Schema: zvpn; Owner: -
--

ALTER TABLE zvpn.peer_endpoint_events ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME zvpn.peer_endpoint_events_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: peer_live_metrics; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.peer_live_metrics (
    peer_id uuid NOT NULL,
    endpoint_ip inet,
    endpoint_seen_at timestamp with time zone,
    sampled_at timestamp with time zone NOT NULL,
    present boolean NOT NULL,
    credential_version integer NOT NULL,
    handshake_epoch bigint NOT NULL,
    rx_bytes bigint NOT NULL,
    tx_bytes bigint NOT NULL,
    rx_bytes_per_second double precision,
    tx_bytes_per_second double precision,
    counter_epoch integer DEFAULT 0 NOT NULL
);


--
-- Name: peer_one_time_credentials; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.peer_one_time_credentials (
    id uuid DEFAULT uuidv7() NOT NULL,
    peer_id uuid NOT NULL,
    credential_version integer NOT NULL,
    encryption_algorithm character varying(30) DEFAULT 'AES-256-GCM'::character varying NOT NULL,
    encrypted_config bytea NOT NULL,
    nonce bytea NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    delivered_at timestamp with time zone,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT peer_one_time_credentials_algorithm_check CHECK (((encryption_algorithm)::text = 'AES-256-GCM'::text)),
    CONSTRAINT peer_one_time_credentials_delivered_check CHECK (((delivered_at IS NULL) OR (delivered_at >= created_at))),
    CONSTRAINT peer_one_time_credentials_expiry_check CHECK ((expires_at > created_at)),
    CONSTRAINT peer_one_time_credentials_nonce_check CHECK ((octet_length(nonce) = 12)),
    CONSTRAINT peer_one_time_credentials_revoked_check CHECK (((revoked_at IS NULL) OR (revoked_at >= created_at))),
    CONSTRAINT peer_one_time_credentials_version_check CHECK ((credential_version > 0))
);


--
-- Name: TABLE peer_one_time_credentials; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON TABLE zvpn.peer_one_time_credentials IS 'Temporary AES-256-GCM encrypted one-time WireGuard client configurations.';


--
-- Name: COLUMN peer_one_time_credentials.encrypted_config; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.peer_one_time_credentials.encrypted_config IS 'Encrypted complete client configuration. Never plaintext.';


--
-- Name: COLUMN peer_one_time_credentials.nonce; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.peer_one_time_credentials.nonce IS '96-bit AES-GCM nonce unique to this encrypted credential.';


--
-- Name: peer_runtime_state; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.peer_runtime_state (
    peer_id uuid NOT NULL,
    actual_state character varying(20) DEFAULT 'unknown'::character varying NOT NULL,
    sync_status character varying(20) DEFAULT 'pending'::character varying NOT NULL,
    endpoint_ip inet,
    endpoint_port integer,
    latest_handshake_at timestamp with time zone,
    rx_bytes_total bigint DEFAULT 0 NOT NULL,
    tx_bytes_total bigint DEFAULT 0 NOT NULL,
    collected_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT peer_runtime_state_actual_state_check CHECK (((actual_state)::text = ANY ((ARRAY['present'::character varying, 'missing'::character varying, 'disabled'::character varying, 'unknown'::character varying])::text[]))),
    CONSTRAINT peer_runtime_state_endpoint_port_check CHECK (((endpoint_port IS NULL) OR ((endpoint_port >= 1) AND (endpoint_port <= 65535)))),
    CONSTRAINT peer_runtime_state_rx_bytes_total_check CHECK ((rx_bytes_total >= 0)),
    CONSTRAINT peer_runtime_state_sync_status_check CHECK (((sync_status)::text = ANY ((ARRAY['in_sync'::character varying, 'drift'::character varying, 'failed'::character varying, 'pending'::character varying])::text[]))),
    CONSTRAINT peer_runtime_state_tx_bytes_total_check CHECK ((tx_bytes_total >= 0))
);


--
-- Name: peer_usage_cursor; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.peer_usage_cursor (
    peer_id uuid NOT NULL,
    tracking_started_at timestamp with time zone NOT NULL,
    sampled_at timestamp with time zone NOT NULL,
    present boolean NOT NULL,
    credential_version integer NOT NULL,
    rx_bytes bigint NOT NULL,
    tx_bytes bigint NOT NULL,
    CONSTRAINT peer_usage_cursor_rx_bytes_check CHECK ((rx_bytes >= 0)),
    CONSTRAINT peer_usage_cursor_tx_bytes_check CHECK ((tx_bytes >= 0))
);


--
-- Name: peer_usage_daily; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.peer_usage_daily (
    peer_id uuid NOT NULL,
    usage_date date NOT NULL,
    rx_bytes bigint DEFAULT 0 NOT NULL,
    tx_bytes bigint DEFAULT 0 NOT NULL,
    observed_from timestamp with time zone NOT NULL,
    observed_through timestamp with time zone NOT NULL,
    partial_start boolean DEFAULT false NOT NULL,
    has_gaps boolean DEFAULT false NOT NULL,
    estimated boolean DEFAULT false NOT NULL,
    counter_resets integer DEFAULT 0 NOT NULL,
    CONSTRAINT peer_usage_daily_counter_resets_check CHECK ((counter_resets >= 0)),
    CONSTRAINT peer_usage_daily_rx_bytes_check CHECK ((rx_bytes >= 0)),
    CONSTRAINT peer_usage_daily_tx_bytes_check CHECK ((tx_bytes >= 0))
);


--
-- Name: permissions; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.permissions (
    id uuid DEFAULT uuidv7() NOT NULL,
    permission_code character varying(100) NOT NULL,
    category character varying(50) NOT NULL,
    description text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: policy_rules; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.policy_rules (
    id uuid DEFAULT uuidv7() NOT NULL,
    policy_id uuid NOT NULL,
    priority integer DEFAULT 100 NOT NULL,
    destination_type character varying(20) NOT NULL,
    destination_value text NOT NULL,
    protocol character varying(10) DEFAULT 'any'::character varying NOT NULL,
    port_start integer,
    port_end integer,
    action character varying(10) NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT policy_rules_action_check CHECK (((action)::text = ANY ((ARRAY['allow'::character varying, 'drop'::character varying])::text[]))),
    CONSTRAINT policy_rules_check CHECK (((port_end IS NULL) OR (port_start IS NULL) OR (port_end >= port_start))),
    CONSTRAINT policy_rules_destination_type_check CHECK (((destination_type)::text = ANY ((ARRAY['ip'::character varying, 'cidr'::character varying, 'domain'::character varying])::text[]))),
    CONSTRAINT policy_rules_port_end_check CHECK (((port_end IS NULL) OR ((port_end >= 1) AND (port_end <= 65535)))),
    CONSTRAINT policy_rules_port_start_check CHECK (((port_start IS NULL) OR ((port_start >= 1) AND (port_start <= 65535)))),
    CONSTRAINT policy_rules_protocol_check CHECK (((protocol)::text = ANY ((ARRAY['any'::character varying, 'tcp'::character varying, 'udp'::character varying, 'icmp'::character varying])::text[])))
);


--
-- Name: role_permissions; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.role_permissions (
    role_id uuid NOT NULL,
    permission_id uuid NOT NULL
);


--
-- Name: roles; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.roles (
    id uuid DEFAULT uuidv7() NOT NULL,
    role_name character varying(64) NOT NULL,
    description text,
    is_system boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: schema_migrations; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.schema_migrations (
    version character varying(50) NOT NULL,
    description text NOT NULL,
    applied_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: system_settings; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.system_settings (
    setting_key character varying(150) NOT NULL,
    setting_value jsonb NOT NULL,
    updated_by uuid,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: vpn_ip_allocations; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.vpn_ip_allocations (
    id uuid DEFAULT uuidv7() NOT NULL,
    pool_id uuid NOT NULL,
    peer_id uuid,
    ip_address inet NOT NULL,
    allocation_type character varying(20) NOT NULL,
    status character varying(20) DEFAULT 'active'::character varying NOT NULL,
    reserved_reason text,
    allocated_at timestamp with time zone DEFAULT now() NOT NULL,
    released_at timestamp with time zone,
    CONSTRAINT vpn_ip_allocations_allocation_type_check CHECK (((allocation_type)::text = ANY ((ARRAY['assigned'::character varying, 'reserved'::character varying])::text[]))),
    CONSTRAINT vpn_ip_allocations_status_check CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'released'::character varying])::text[])))
);


--
-- Name: vpn_peers; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.vpn_peers (
    id uuid DEFAULT uuidv7() NOT NULL,
    vpn_user_id uuid NOT NULL,
    peer_name character varying(128) NOT NULL,
    public_key text NOT NULL,
    desired_state character varying(20) DEFAULT 'enabled'::character varying NOT NULL,
    credential_version integer DEFAULT 1 NOT NULL,
    config_delivery_status character varying(30) DEFAULT 'pending'::character varying NOT NULL,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    disabled_at timestamp with time zone,
    deleted_at timestamp with time zone,
    CONSTRAINT vpn_peers_config_delivery_status_check CHECK (((config_delivery_status)::text = ANY ((ARRAY['pending'::character varying, 'available_once'::character varying, 'delivered'::character varying, 'regenerated'::character varying, 'revoked'::character varying])::text[]))),
    CONSTRAINT vpn_peers_credential_version_check CHECK ((credential_version > 0)),
    CONSTRAINT vpn_peers_desired_state_check CHECK (((desired_state)::text = ANY ((ARRAY['enabled'::character varying, 'disabled'::character varying, 'deleted'::character varying])::text[])))
);


--
-- Name: vpn_sessions; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.vpn_sessions (
    id uuid DEFAULT uuidv7() NOT NULL,
    peer_id uuid NOT NULL,
    session_state character varying(20) DEFAULT 'active'::character varying NOT NULL,
    connected_at timestamp with time zone NOT NULL,
    disconnected_at timestamp with time zone,
    endpoint_ip inet,
    endpoint_port integer,
    rx_bytes_start bigint DEFAULT 0 NOT NULL,
    rx_bytes_end bigint,
    tx_bytes_start bigint DEFAULT 0 NOT NULL,
    tx_bytes_end bigint,
    archive_path text,
    archive_status character varying(20) DEFAULT 'open'::character varying NOT NULL,
    retention_until timestamp with time zone NOT NULL,
    retention_extended_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT vpn_sessions_archive_status_check CHECK (((archive_status)::text = ANY ((ARRAY['open'::character varying, 'pending'::character varying, 'zipped'::character varying, 'deleted'::character varying, 'failed'::character varying])::text[]))),
    CONSTRAINT vpn_sessions_check CHECK (((disconnected_at IS NULL) OR (disconnected_at >= connected_at))),
    CONSTRAINT vpn_sessions_endpoint_port_check CHECK (((endpoint_port IS NULL) OR ((endpoint_port >= 1) AND (endpoint_port <= 65535)))),
    CONSTRAINT vpn_sessions_rx_bytes_end_check CHECK (((rx_bytes_end IS NULL) OR (rx_bytes_end >= 0))),
    CONSTRAINT vpn_sessions_rx_bytes_start_check CHECK ((rx_bytes_start >= 0)),
    CONSTRAINT vpn_sessions_session_state_check CHECK (((session_state)::text = ANY ((ARRAY['active'::character varying, 'closed'::character varying])::text[]))),
    CONSTRAINT vpn_sessions_tx_bytes_end_check CHECK (((tx_bytes_end IS NULL) OR (tx_bytes_end >= 0))),
    CONSTRAINT vpn_sessions_tx_bytes_start_check CHECK ((tx_bytes_start >= 0))
);


--
-- Name: vpn_users; Type: TABLE; Schema: zvpn; Owner: -
--

CREATE TABLE zvpn.vpn_users (
    id uuid DEFAULT uuidv7() NOT NULL,
    username character varying(64) NOT NULL,
    display_name character varying(128),
    status character varying(20) DEFAULT 'active'::character varying NOT NULL,
    expires_at timestamp with time zone,
    notes text,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    email_id character varying(254) DEFAULT 'NA'::character varying NOT NULL,
    access_expired_at timestamp with time zone,
    access_expiry_actor_id uuid,
    access_expiry_operation_id uuid,
    access_expiry_set_at timestamp with time zone,
    access_expiry_quarterly boolean DEFAULT false NOT NULL,
    after_hours_alerts_enabled_at timestamp with time zone,
    config_endpoint text,
    CONSTRAINT vpn_users_status_check CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'disabled'::character varying, 'expired'::character varying, 'deleted'::character varying])::text[])))
);


--
-- Name: COLUMN vpn_users.username; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.vpn_users.username IS 'Technical VPN username used for VPN identity and configuration naming';


--
-- Name: COLUMN vpn_users.display_name; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.vpn_users.display_name IS 'Actual Username / human-readable user name';


--
-- Name: COLUMN vpn_users.notes; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.vpn_users.notes IS 'Administrative remark for the VPN user';


--
-- Name: COLUMN vpn_users.email_id; Type: COMMENT; Schema: zvpn; Owner: -
--

COMMENT ON COLUMN zvpn.vpn_users.email_id IS 'User email address. NA when not applicable or not supplied';


--
-- Name: access_disable_notifications access_disable_notifications_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_disable_notifications
    ADD CONSTRAINT access_disable_notifications_pkey PRIMARY KEY (id);


--
-- Name: access_disable_notifications access_disable_notifications_vpn_user_id_expires_at_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_disable_notifications
    ADD CONSTRAINT access_disable_notifications_vpn_user_id_expires_at_key UNIQUE (vpn_user_id, expires_at);


--
-- Name: access_expiry_reminders access_expiry_reminders_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_expiry_reminders
    ADD CONSTRAINT access_expiry_reminders_pkey PRIMARY KEY (id);


--
-- Name: access_extension_confirmations access_extension_confirmations_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_extension_confirmations
    ADD CONSTRAINT access_extension_confirmations_pkey PRIMARY KEY (id);


--
-- Name: access_extension_confirmations access_extension_confirmations_vpn_user_id_expires_at_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_extension_confirmations
    ADD CONSTRAINT access_extension_confirmations_vpn_user_id_expires_at_key UNIQUE (vpn_user_id, expires_at);


--
-- Name: access_policies access_policies_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_policies
    ADD CONSTRAINT access_policies_pkey PRIMARY KEY (id);


--
-- Name: after_hours_alert_mail after_hours_alert_mail_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.after_hours_alert_mail
    ADD CONSTRAINT after_hours_alert_mail_pkey PRIMARY KEY (id);


--
-- Name: after_hours_alert_mail after_hours_alert_mail_vpn_user_id_connection_number_event__key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.after_hours_alert_mail
    ADD CONSTRAINT after_hours_alert_mail_vpn_user_id_connection_number_event__key UNIQUE (vpn_user_id, connection_number, event_kind);


--
-- Name: after_hours_alert_state after_hours_alert_state_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.after_hours_alert_state
    ADD CONSTRAINT after_hours_alert_state_pkey PRIMARY KEY (vpn_user_id);


--
-- Name: after_hours_digest_mail after_hours_digest_mail_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.after_hours_digest_mail
    ADD CONSTRAINT after_hours_digest_mail_pkey PRIMARY KEY (id);


--
-- Name: after_hours_digest_mail after_hours_digest_mail_vpn_user_id_window_date_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.after_hours_digest_mail
    ADD CONSTRAINT after_hours_digest_mail_vpn_user_id_window_date_key UNIQUE (vpn_user_id, window_date);


--
-- Name: audit_events audit_events_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.audit_events
    ADD CONSTRAINT audit_events_pkey PRIMARY KEY (id);


--
-- Name: bandwidth_samples bandwidth_samples_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bandwidth_samples
    ADD CONSTRAINT bandwidth_samples_pkey PRIMARY KEY (peer_id, collected_at);


--
-- Name: bulk_config_archive bulk_config_archive_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_config_archive
    ADD CONSTRAINT bulk_config_archive_pkey PRIMARY KEY (row_id);


--
-- Name: bulk_csv_batches bulk_csv_batches_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_csv_batches
    ADD CONSTRAINT bulk_csv_batches_pkey PRIMARY KEY (id);


--
-- Name: bulk_csv_rows bulk_csv_rows_batch_id_row_number_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_csv_rows
    ADD CONSTRAINT bulk_csv_rows_batch_id_row_number_key UNIQUE (batch_id, row_number);


--
-- Name: bulk_csv_rows bulk_csv_rows_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_csv_rows
    ADD CONSTRAINT bulk_csv_rows_pkey PRIMARY KEY (id);


--
-- Name: bulk_operation_items bulk_operation_items_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_operation_items
    ADD CONSTRAINT bulk_operation_items_pkey PRIMARY KEY (id);


--
-- Name: bulk_operations bulk_operations_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_operations
    ADD CONSTRAINT bulk_operations_pkey PRIMARY KEY (id);


--
-- Name: bulk_user_import_rows bulk_user_import_rows_csv_row_unique; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_user_import_rows
    ADD CONSTRAINT bulk_user_import_rows_csv_row_unique UNIQUE (import_id, csv_row_number);


--
-- Name: bulk_user_import_rows bulk_user_import_rows_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_user_import_rows
    ADD CONSTRAINT bulk_user_import_rows_pkey PRIMARY KEY (id);


--
-- Name: bulk_user_import_rows bulk_user_import_rows_serial_unique; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_user_import_rows
    ADD CONSTRAINT bulk_user_import_rows_serial_unique UNIQUE (import_id, serial_no);


--
-- Name: bulk_user_imports bulk_user_imports_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_user_imports
    ADD CONSTRAINT bulk_user_imports_pkey PRIMARY KEY (id);


--
-- Name: config_revisions config_revisions_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.config_revisions
    ADD CONSTRAINT config_revisions_pkey PRIMARY KEY (id);


--
-- Name: config_revisions config_revisions_resource_type_resource_id_revision_number_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.config_revisions
    ADD CONSTRAINT config_revisions_resource_type_resource_id_revision_number_key UNIQUE (resource_type, resource_id, revision_number);


--
-- Name: console_sessions console_sessions_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.console_sessions
    ADD CONSTRAINT console_sessions_pkey PRIMARY KEY (id);


--
-- Name: console_user_roles console_user_roles_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.console_user_roles
    ADD CONSTRAINT console_user_roles_pkey PRIMARY KEY (console_user_id, role_id);


--
-- Name: console_users console_users_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.console_users
    ADD CONSTRAINT console_users_pkey PRIMARY KEY (id);


--
-- Name: contributors contributors_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.contributors
    ADD CONSTRAINT contributors_pkey PRIMARY KEY (id);


--
-- Name: controller_jobs controller_jobs_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.controller_jobs
    ADD CONSTRAINT controller_jobs_pkey PRIMARY KEY (id);


--
-- Name: access_expiry_reminders expiry_reminder_slot_unique; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_expiry_reminders
    ADD CONSTRAINT expiry_reminder_slot_unique UNIQUE (vpn_user_id, expires_at, reminder_kind, due_at);


--
-- Name: health_samples health_samples_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.health_samples
    ADD CONSTRAINT health_samples_pkey PRIMARY KEY (asset_id, collected_at);


--
-- Name: infrastructure_assets infrastructure_assets_asset_name_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.infrastructure_assets
    ADD CONSTRAINT infrastructure_assets_asset_name_key UNIQUE (asset_name);


--
-- Name: infrastructure_assets infrastructure_assets_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.infrastructure_assets
    ADD CONSTRAINT infrastructure_assets_pkey PRIMARY KEY (id);


--
-- Name: ip_location_cache ip_location_cache_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.ip_location_cache
    ADD CONSTRAINT ip_location_cache_pkey PRIMARY KEY (ip);


--
-- Name: ip_pools ip_pools_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.ip_pools
    ADD CONSTRAINT ip_pools_pkey PRIMARY KEY (id);


--
-- Name: ip_pools ip_pools_pool_name_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.ip_pools
    ADD CONSTRAINT ip_pools_pool_name_key UNIQUE (pool_name);


--
-- Name: ip_pools ip_pools_vpn_cidr_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.ip_pools
    ADD CONSTRAINT ip_pools_vpn_cidr_key UNIQUE (vpn_cidr);


--
-- Name: mail_delivery_jobs mail_delivery_jobs_actor_id_request_id_vpn_user_id_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.mail_delivery_jobs
    ADD CONSTRAINT mail_delivery_jobs_actor_id_request_id_vpn_user_id_key UNIQUE (actor_id, request_id, vpn_user_id);


--
-- Name: mail_delivery_jobs mail_delivery_jobs_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.mail_delivery_jobs
    ADD CONSTRAINT mail_delivery_jobs_pkey PRIMARY KEY (id);


--
-- Name: mail_sender_control mail_sender_control_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.mail_sender_control
    ADD CONSTRAINT mail_sender_control_pkey PRIMARY KEY (id);


--
-- Name: peer_endpoint_events peer_endpoint_events_peer_id_observed_at_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_endpoint_events
    ADD CONSTRAINT peer_endpoint_events_peer_id_observed_at_key UNIQUE (peer_id, observed_at);


--
-- Name: peer_endpoint_events peer_endpoint_events_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_endpoint_events
    ADD CONSTRAINT peer_endpoint_events_pkey PRIMARY KEY (id);


--
-- Name: peer_live_metrics peer_live_metrics_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_live_metrics
    ADD CONSTRAINT peer_live_metrics_pkey PRIMARY KEY (peer_id);


--
-- Name: peer_one_time_credentials peer_one_time_credentials_peer_version_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_one_time_credentials
    ADD CONSTRAINT peer_one_time_credentials_peer_version_key UNIQUE (peer_id, credential_version);


--
-- Name: peer_one_time_credentials peer_one_time_credentials_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_one_time_credentials
    ADD CONSTRAINT peer_one_time_credentials_pkey PRIMARY KEY (id);


--
-- Name: peer_runtime_state peer_runtime_state_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_runtime_state
    ADD CONSTRAINT peer_runtime_state_pkey PRIMARY KEY (peer_id);


--
-- Name: peer_usage_cursor peer_usage_cursor_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_usage_cursor
    ADD CONSTRAINT peer_usage_cursor_pkey PRIMARY KEY (peer_id);


--
-- Name: peer_usage_daily peer_usage_daily_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_usage_daily
    ADD CONSTRAINT peer_usage_daily_pkey PRIMARY KEY (peer_id, usage_date);


--
-- Name: permissions permissions_permission_code_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.permissions
    ADD CONSTRAINT permissions_permission_code_key UNIQUE (permission_code);


--
-- Name: permissions permissions_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.permissions
    ADD CONSTRAINT permissions_pkey PRIMARY KEY (id);


--
-- Name: policy_rules policy_rules_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.policy_rules
    ADD CONSTRAINT policy_rules_pkey PRIMARY KEY (id);


--
-- Name: role_permissions role_permissions_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.role_permissions
    ADD CONSTRAINT role_permissions_pkey PRIMARY KEY (role_id, permission_id);


--
-- Name: roles roles_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.roles
    ADD CONSTRAINT roles_pkey PRIMARY KEY (id);


--
-- Name: roles roles_role_name_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.roles
    ADD CONSTRAINT roles_role_name_key UNIQUE (role_name);


--
-- Name: schema_migrations schema_migrations_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.schema_migrations
    ADD CONSTRAINT schema_migrations_pkey PRIMARY KEY (version);


--
-- Name: system_settings system_settings_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.system_settings
    ADD CONSTRAINT system_settings_pkey PRIMARY KEY (setting_key);


--
-- Name: vpn_ip_allocations vpn_ip_allocations_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_ip_allocations
    ADD CONSTRAINT vpn_ip_allocations_pkey PRIMARY KEY (id);


--
-- Name: vpn_peers vpn_peers_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_peers
    ADD CONSTRAINT vpn_peers_pkey PRIMARY KEY (id);


--
-- Name: vpn_peers vpn_peers_public_key_key; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_peers
    ADD CONSTRAINT vpn_peers_public_key_key UNIQUE (public_key);


--
-- Name: vpn_sessions vpn_sessions_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_sessions
    ADD CONSTRAINT vpn_sessions_pkey PRIMARY KEY (id);


--
-- Name: vpn_users vpn_users_pkey; Type: CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_users
    ADD CONSTRAINT vpn_users_pkey PRIMARY KEY (id);


--
-- Name: access_disable_due_idx; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX access_disable_due_idx ON zvpn.access_disable_notifications USING btree (available_at) WHERE ((status)::text = 'queued'::text);


--
-- Name: access_disable_submitted_idx; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX access_disable_submitted_idx ON zvpn.access_disable_notifications USING btree (submitted_at) WHERE (submitted_at IS NOT NULL);


--
-- Name: access_expiry_reminder_due_idx; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX access_expiry_reminder_due_idx ON zvpn.access_expiry_reminders USING btree (due_at) WHERE ((status)::text = ANY ((ARRAY['scheduled'::character varying, 'queued'::character varying])::text[]));


--
-- Name: access_expiry_reminder_submitted_idx; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX access_expiry_reminder_submitted_idx ON zvpn.access_expiry_reminders USING btree (submitted_at) WHERE (submitted_at IS NOT NULL);


--
-- Name: access_expiry_reminder_user_idx; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX access_expiry_reminder_user_idx ON zvpn.access_expiry_reminders USING btree (vpn_user_id, created_at DESC);


--
-- Name: access_extension_due_idx; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX access_extension_due_idx ON zvpn.access_extension_confirmations USING btree (available_at) WHERE ((status)::text = 'queued'::text);


--
-- Name: access_extension_submitted_idx; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX access_extension_submitted_idx ON zvpn.access_extension_confirmations USING btree (submitted_at) WHERE (submitted_at IS NOT NULL);


--
-- Name: after_hours_alert_digest_start; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX after_hours_alert_digest_start ON zvpn.after_hours_alert_mail USING btree (digest_date, vpn_user_id, enabled_at) WHERE (digest_date IS NOT NULL);


--
-- Name: after_hours_alert_mail_due; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX after_hours_alert_mail_due ON zvpn.after_hours_alert_mail USING btree (available_at) WHERE (status = 'queued'::text);


--
-- Name: after_hours_alert_mail_submitted; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX after_hours_alert_mail_submitted ON zvpn.after_hours_alert_mail USING btree (submitted_at) WHERE (submitted_at IS NOT NULL);


--
-- Name: after_hours_digest_due; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX after_hours_digest_due ON zvpn.after_hours_digest_mail USING btree (available_at) WHERE (status = 'queued'::text);


--
-- Name: after_hours_digest_submitted; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX after_hours_digest_submitted ON zvpn.after_hours_digest_mail USING btree (submitted_at) WHERE (submitted_at IS NOT NULL);


--
-- Name: bulk_config_archive_batch; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX bulk_config_archive_batch ON zvpn.bulk_config_archive USING btree (batch_id);


--
-- Name: bulk_csv_batches_recent; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX bulk_csv_batches_recent ON zvpn.bulk_csv_batches USING btree (created_at DESC);


--
-- Name: bulk_csv_rows_queue; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX bulk_csv_rows_queue ON zvpn.bulk_csv_rows USING btree (batch_id, state, row_number);


--
-- Name: bulk_csv_rows_user; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX bulk_csv_rows_user ON zvpn.bulk_csv_rows USING btree (user_id);


--
-- Name: contributors_active_name; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX contributors_active_name ON zvpn.contributors USING btree (lower(name)) WHERE (deleted_at IS NULL);


--
-- Name: ix_access_policies_peer; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_access_policies_peer ON zvpn.access_policies USING btree (peer_id);


--
-- Name: ix_audit_events_action; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_audit_events_action ON zvpn.audit_events USING btree (action);


--
-- Name: ix_audit_events_actor; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_audit_events_actor ON zvpn.audit_events USING btree (actor_console_user_id);


--
-- Name: ix_audit_events_created_at; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_audit_events_created_at ON zvpn.audit_events USING btree (created_at DESC);


--
-- Name: ix_bandwidth_samples_time; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_bandwidth_samples_time ON zvpn.bandwidth_samples USING btree (collected_at DESC);


--
-- Name: ix_bulk_operation_items_peer; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_bulk_operation_items_peer ON zvpn.bulk_operation_items USING btree (vpn_peer_id);


--
-- Name: ix_bulk_operation_items_status; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_bulk_operation_items_status ON zvpn.bulk_operation_items USING btree (bulk_operation_id, status);


--
-- Name: ix_bulk_operation_items_user; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_bulk_operation_items_user ON zvpn.bulk_operation_items USING btree (vpn_user_id);


--
-- Name: ix_bulk_operations_created_at; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_bulk_operations_created_at ON zvpn.bulk_operations USING btree (created_at DESC);


--
-- Name: ix_bulk_operations_source_import; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_bulk_operations_source_import ON zvpn.bulk_operations USING btree (source_import_id) WHERE (source_import_id IS NOT NULL);


--
-- Name: ix_bulk_operations_status; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_bulk_operations_status ON zvpn.bulk_operations USING btree (status);


--
-- Name: ix_bulk_user_import_rows_provisioning; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_bulk_user_import_rows_provisioning ON zvpn.bulk_user_import_rows USING btree (import_id, provisioning_status);


--
-- Name: ix_bulk_user_import_rows_status; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_bulk_user_import_rows_status ON zvpn.bulk_user_import_rows USING btree (import_id, validation_status);


--
-- Name: ix_bulk_user_imports_created_at; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_bulk_user_imports_created_at ON zvpn.bulk_user_imports USING btree (created_at);


--
-- Name: ix_bulk_user_imports_status; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_bulk_user_imports_status ON zvpn.bulk_user_imports USING btree (status);


--
-- Name: ix_console_sessions_active_user; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_console_sessions_active_user ON zvpn.console_sessions USING btree (console_user_id, idle_expires_at, absolute_expires_at) WHERE (revoked_at IS NULL);


--
-- Name: ix_console_sessions_cleanup; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_console_sessions_cleanup ON zvpn.console_sessions USING btree (absolute_expires_at);


--
-- Name: ix_console_sessions_user; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_console_sessions_user ON zvpn.console_sessions USING btree (console_user_id);


--
-- Name: ix_controller_jobs_pending; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_controller_jobs_pending ON zvpn.controller_jobs USING btree (status, available_at);


--
-- Name: ix_controller_jobs_resource; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_controller_jobs_resource ON zvpn.controller_jobs USING btree (resource_type, resource_id);


--
-- Name: ix_health_samples_time; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_health_samples_time ON zvpn.health_samples USING btree (collected_at DESC);


--
-- Name: ix_ip_location_due; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_ip_location_due ON zvpn.ip_location_cache USING btree (next_lookup_at);


--
-- Name: ix_peer_endpoint_history; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_peer_endpoint_history ON zvpn.peer_endpoint_events USING btree (peer_id, observed_at DESC, id DESC);


--
-- Name: ix_peer_one_time_credentials_available; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_peer_one_time_credentials_available ON zvpn.peer_one_time_credentials USING btree (expires_at) WHERE ((delivered_at IS NULL) AND (revoked_at IS NULL));


--
-- Name: ix_peer_one_time_credentials_peer; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_peer_one_time_credentials_peer ON zvpn.peer_one_time_credentials USING btree (peer_id);


--
-- Name: ix_policy_rules_policy_priority; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_policy_rules_policy_priority ON zvpn.policy_rules USING btree (policy_id, priority);


--
-- Name: ix_usage_daily_date; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_usage_daily_date ON zvpn.peer_usage_daily USING btree (usage_date);


--
-- Name: ix_vpn_peers_user; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_vpn_peers_user ON zvpn.vpn_peers USING btree (vpn_user_id);


--
-- Name: ix_vpn_sessions_peer_connected; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_vpn_sessions_peer_connected ON zvpn.vpn_sessions USING btree (peer_id, connected_at DESC);


--
-- Name: ix_vpn_sessions_retention; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX ix_vpn_sessions_retention ON zvpn.vpn_sessions USING btree (retention_until);


--
-- Name: mail_delivery_active_credential; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX mail_delivery_active_credential ON zvpn.mail_delivery_jobs USING btree (credential_id) WHERE ((credential_id IS NOT NULL) AND ((status)::text = ANY ((ARRAY['queued'::character varying, 'sending'::character varying, 'needs_review'::character varying, 'accepted'::character varying])::text[])));


--
-- Name: mail_delivery_bulk; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX mail_delivery_bulk ON zvpn.mail_delivery_jobs USING btree (bulk_batch_id, status);


--
-- Name: mail_delivery_queue; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX mail_delivery_queue ON zvpn.mail_delivery_jobs USING btree (status, created_at);


--
-- Name: mail_delivery_submitted; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX mail_delivery_submitted ON zvpn.mail_delivery_jobs USING btree (submitted_at) WHERE (submitted_at IS NOT NULL);


--
-- Name: mail_delivery_user; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX mail_delivery_user ON zvpn.mail_delivery_jobs USING btree (vpn_user_id, created_at);


--
-- Name: ux_access_policies_enabled_peer; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_access_policies_enabled_peer ON zvpn.access_policies USING btree (peer_id) WHERE (enabled = true);


--
-- Name: ux_bulk_operation_items_controller_job; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_bulk_operation_items_controller_job ON zvpn.bulk_operation_items USING btree (controller_job_id) WHERE (controller_job_id IS NOT NULL);


--
-- Name: ux_bulk_operation_items_user; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_bulk_operation_items_user ON zvpn.bulk_operation_items USING btree (bulk_operation_id, vpn_user_id) WHERE (vpn_user_id IS NOT NULL);


--
-- Name: ux_bulk_operations_active_import_action; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_bulk_operations_active_import_action ON zvpn.bulk_operations USING btree (source_import_id, operation_type) WHERE (((source_type)::text = 'import_batch'::text) AND (source_import_id IS NOT NULL) AND ((status)::text = ANY ((ARRAY['queued'::character varying, 'processing'::character varying])::text[])));


--
-- Name: ux_bulk_user_import_ip; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_bulk_user_import_ip ON zvpn.bulk_user_import_rows USING btree (import_id, ip_address);


--
-- Name: ux_bulk_user_import_rows_controller_job; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_bulk_user_import_rows_controller_job ON zvpn.bulk_user_import_rows USING btree (controller_job_id) WHERE (controller_job_id IS NOT NULL);


--
-- Name: ux_bulk_user_import_rows_ip_allocation; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_bulk_user_import_rows_ip_allocation ON zvpn.bulk_user_import_rows USING btree (ip_allocation_id) WHERE (ip_allocation_id IS NOT NULL);


--
-- Name: ux_bulk_user_import_username; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_bulk_user_import_username ON zvpn.bulk_user_import_rows USING btree (import_id, lower((username)::text));


--
-- Name: ux_console_sessions_csrf_hash; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_console_sessions_csrf_hash ON zvpn.console_sessions USING btree (csrf_token_hash);


--
-- Name: ux_console_sessions_token_hash; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_console_sessions_token_hash ON zvpn.console_sessions USING btree (session_token_hash);


--
-- Name: ux_console_users_email; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_console_users_email ON zvpn.console_users USING btree (lower((email)::text)) WHERE (email IS NOT NULL);


--
-- Name: ux_console_users_username; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_console_users_username ON zvpn.console_users USING btree (lower((username)::text));


--
-- Name: ux_roles_role_name_ci; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_roles_role_name_ci ON zvpn.roles USING btree (lower((role_name)::text));


--
-- Name: ux_vpn_ip_active_address; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_vpn_ip_active_address ON zvpn.vpn_ip_allocations USING btree (ip_address) WHERE ((status)::text = 'active'::text);


--
-- Name: ux_vpn_ip_active_peer; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_vpn_ip_active_peer ON zvpn.vpn_ip_allocations USING btree (peer_id) WHERE (((status)::text = 'active'::text) AND (peer_id IS NOT NULL));


--
-- Name: ux_vpn_peers_active_name_per_user; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_vpn_peers_active_name_per_user ON zvpn.vpn_peers USING btree (vpn_user_id, lower((peer_name)::text)) WHERE (deleted_at IS NULL);


--
-- Name: ux_vpn_sessions_active_peer; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_vpn_sessions_active_peer ON zvpn.vpn_sessions USING btree (peer_id) WHERE ((session_state)::text = 'active'::text);


--
-- Name: ux_vpn_users_active_username; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE UNIQUE INDEX ux_vpn_users_active_username ON zvpn.vpn_users USING btree (lower((username)::text)) WHERE (deleted_at IS NULL);


--
-- Name: vpn_users_pending_expiry_idx; Type: INDEX; Schema: zvpn; Owner: -
--

CREATE INDEX vpn_users_pending_expiry_idx ON zvpn.vpn_users USING btree (expires_at) WHERE ((expires_at IS NOT NULL) AND (deleted_at IS NULL));


--
-- Name: access_policies trg_access_policies_updated_at; Type: TRIGGER; Schema: zvpn; Owner: -
--

CREATE TRIGGER trg_access_policies_updated_at BEFORE UPDATE ON zvpn.access_policies FOR EACH ROW EXECUTE FUNCTION zvpn.set_updated_at();


--
-- Name: bulk_operation_items trg_bulk_operation_items_updated_at; Type: TRIGGER; Schema: zvpn; Owner: -
--

CREATE TRIGGER trg_bulk_operation_items_updated_at BEFORE UPDATE ON zvpn.bulk_operation_items FOR EACH ROW EXECUTE FUNCTION zvpn.set_updated_at();


--
-- Name: bulk_operations trg_bulk_operations_updated_at; Type: TRIGGER; Schema: zvpn; Owner: -
--

CREATE TRIGGER trg_bulk_operations_updated_at BEFORE UPDATE ON zvpn.bulk_operations FOR EACH ROW EXECUTE FUNCTION zvpn.set_updated_at();


--
-- Name: bulk_user_import_rows trg_bulk_user_import_rows_updated_at; Type: TRIGGER; Schema: zvpn; Owner: -
--

CREATE TRIGGER trg_bulk_user_import_rows_updated_at BEFORE UPDATE ON zvpn.bulk_user_import_rows FOR EACH ROW EXECUTE FUNCTION zvpn.set_updated_at();


--
-- Name: console_users trg_console_users_updated_at; Type: TRIGGER; Schema: zvpn; Owner: -
--

CREATE TRIGGER trg_console_users_updated_at BEFORE UPDATE ON zvpn.console_users FOR EACH ROW EXECUTE FUNCTION zvpn.set_updated_at();


--
-- Name: controller_jobs trg_controller_jobs_updated_at; Type: TRIGGER; Schema: zvpn; Owner: -
--

CREATE TRIGGER trg_controller_jobs_updated_at BEFORE UPDATE ON zvpn.controller_jobs FOR EACH ROW EXECUTE FUNCTION zvpn.set_updated_at();


--
-- Name: roles trg_roles_updated_at; Type: TRIGGER; Schema: zvpn; Owner: -
--

CREATE TRIGGER trg_roles_updated_at BEFORE UPDATE ON zvpn.roles FOR EACH ROW EXECUTE FUNCTION zvpn.set_updated_at();


--
-- Name: system_settings trg_system_settings_updated_at; Type: TRIGGER; Schema: zvpn; Owner: -
--

CREATE TRIGGER trg_system_settings_updated_at BEFORE UPDATE ON zvpn.system_settings FOR EACH ROW EXECUTE FUNCTION zvpn.set_updated_at();


--
-- Name: vpn_peers trg_vpn_peers_updated_at; Type: TRIGGER; Schema: zvpn; Owner: -
--

CREATE TRIGGER trg_vpn_peers_updated_at BEFORE UPDATE ON zvpn.vpn_peers FOR EACH ROW EXECUTE FUNCTION zvpn.set_updated_at();


--
-- Name: vpn_users trg_vpn_users_updated_at; Type: TRIGGER; Schema: zvpn; Owner: -
--

CREATE TRIGGER trg_vpn_users_updated_at BEFORE UPDATE ON zvpn.vpn_users FOR EACH ROW EXECUTE FUNCTION zvpn.set_updated_at();


--
-- Name: access_disable_notifications access_disable_notifications_actor_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_disable_notifications
    ADD CONSTRAINT access_disable_notifications_actor_id_fkey FOREIGN KEY (actor_id) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: access_disable_notifications access_disable_notifications_disable_job_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_disable_notifications
    ADD CONSTRAINT access_disable_notifications_disable_job_id_fkey FOREIGN KEY (disable_job_id) REFERENCES zvpn.controller_jobs(id);


--
-- Name: access_disable_notifications access_disable_notifications_vpn_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_disable_notifications
    ADD CONSTRAINT access_disable_notifications_vpn_user_id_fkey FOREIGN KEY (vpn_user_id) REFERENCES zvpn.vpn_users(id);


--
-- Name: access_expiry_reminders access_expiry_reminders_actor_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_expiry_reminders
    ADD CONSTRAINT access_expiry_reminders_actor_id_fkey FOREIGN KEY (actor_id) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: access_expiry_reminders access_expiry_reminders_vpn_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_expiry_reminders
    ADD CONSTRAINT access_expiry_reminders_vpn_user_id_fkey FOREIGN KEY (vpn_user_id) REFERENCES zvpn.vpn_users(id);


--
-- Name: access_extension_confirmations access_extension_confirmations_actor_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_extension_confirmations
    ADD CONSTRAINT access_extension_confirmations_actor_id_fkey FOREIGN KEY (actor_id) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: access_extension_confirmations access_extension_confirmations_vpn_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_extension_confirmations
    ADD CONSTRAINT access_extension_confirmations_vpn_user_id_fkey FOREIGN KEY (vpn_user_id) REFERENCES zvpn.vpn_users(id);


--
-- Name: access_policies access_policies_created_by_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_policies
    ADD CONSTRAINT access_policies_created_by_fkey FOREIGN KEY (created_by) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: access_policies access_policies_peer_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.access_policies
    ADD CONSTRAINT access_policies_peer_id_fkey FOREIGN KEY (peer_id) REFERENCES zvpn.vpn_peers(id) ON DELETE CASCADE;


--
-- Name: after_hours_alert_mail after_hours_alert_mail_vpn_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.after_hours_alert_mail
    ADD CONSTRAINT after_hours_alert_mail_vpn_user_id_fkey FOREIGN KEY (vpn_user_id) REFERENCES zvpn.vpn_users(id);


--
-- Name: after_hours_alert_state after_hours_alert_state_vpn_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.after_hours_alert_state
    ADD CONSTRAINT after_hours_alert_state_vpn_user_id_fkey FOREIGN KEY (vpn_user_id) REFERENCES zvpn.vpn_users(id);


--
-- Name: after_hours_digest_mail after_hours_digest_mail_vpn_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.after_hours_digest_mail
    ADD CONSTRAINT after_hours_digest_mail_vpn_user_id_fkey FOREIGN KEY (vpn_user_id) REFERENCES zvpn.vpn_users(id);


--
-- Name: audit_events audit_events_actor_console_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.audit_events
    ADD CONSTRAINT audit_events_actor_console_user_id_fkey FOREIGN KEY (actor_console_user_id) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: bandwidth_samples bandwidth_samples_peer_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bandwidth_samples
    ADD CONSTRAINT bandwidth_samples_peer_id_fkey FOREIGN KEY (peer_id) REFERENCES zvpn.vpn_peers(id) ON DELETE CASCADE;


--
-- Name: bulk_config_archive bulk_config_archive_batch_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_config_archive
    ADD CONSTRAINT bulk_config_archive_batch_id_fkey FOREIGN KEY (batch_id) REFERENCES zvpn.bulk_csv_batches(id);


--
-- Name: bulk_config_archive bulk_config_archive_row_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_config_archive
    ADD CONSTRAINT bulk_config_archive_row_id_fkey FOREIGN KEY (row_id) REFERENCES zvpn.bulk_csv_rows(id);


--
-- Name: bulk_config_archive bulk_config_archive_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_config_archive
    ADD CONSTRAINT bulk_config_archive_user_id_fkey FOREIGN KEY (user_id) REFERENCES zvpn.vpn_users(id);


--
-- Name: bulk_csv_batches bulk_csv_batches_actor_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_csv_batches
    ADD CONSTRAINT bulk_csv_batches_actor_id_fkey FOREIGN KEY (actor_id) REFERENCES zvpn.console_users(id);


--
-- Name: bulk_csv_rows bulk_csv_rows_batch_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_csv_rows
    ADD CONSTRAINT bulk_csv_rows_batch_id_fkey FOREIGN KEY (batch_id) REFERENCES zvpn.bulk_csv_batches(id);


--
-- Name: bulk_csv_rows bulk_csv_rows_provision_job_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_csv_rows
    ADD CONSTRAINT bulk_csv_rows_provision_job_id_fkey FOREIGN KEY (provision_job_id) REFERENCES zvpn.controller_jobs(id);


--
-- Name: bulk_csv_rows bulk_csv_rows_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_csv_rows
    ADD CONSTRAINT bulk_csv_rows_user_id_fkey FOREIGN KEY (user_id) REFERENCES zvpn.vpn_users(id);


--
-- Name: bulk_operation_items bulk_operation_items_controller_job_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_operation_items
    ADD CONSTRAINT bulk_operation_items_controller_job_fkey FOREIGN KEY (controller_job_id) REFERENCES zvpn.controller_jobs(id) ON DELETE SET NULL;


--
-- Name: bulk_operation_items bulk_operation_items_operation_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_operation_items
    ADD CONSTRAINT bulk_operation_items_operation_fkey FOREIGN KEY (bulk_operation_id) REFERENCES zvpn.bulk_operations(id) ON DELETE CASCADE;


--
-- Name: bulk_operation_items bulk_operation_items_vpn_peer_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_operation_items
    ADD CONSTRAINT bulk_operation_items_vpn_peer_fkey FOREIGN KEY (vpn_peer_id) REFERENCES zvpn.vpn_peers(id) ON DELETE SET NULL;


--
-- Name: bulk_operation_items bulk_operation_items_vpn_user_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_operation_items
    ADD CONSTRAINT bulk_operation_items_vpn_user_fkey FOREIGN KEY (vpn_user_id) REFERENCES zvpn.vpn_users(id) ON DELETE SET NULL;


--
-- Name: bulk_operations bulk_operations_created_by_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_operations
    ADD CONSTRAINT bulk_operations_created_by_fkey FOREIGN KEY (created_by) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: bulk_operations bulk_operations_source_import_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_operations
    ADD CONSTRAINT bulk_operations_source_import_id_fkey FOREIGN KEY (source_import_id) REFERENCES zvpn.bulk_user_imports(id) ON DELETE RESTRICT;


--
-- Name: bulk_user_import_rows bulk_user_import_rows_controller_job_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_user_import_rows
    ADD CONSTRAINT bulk_user_import_rows_controller_job_id_fkey FOREIGN KEY (controller_job_id) REFERENCES zvpn.controller_jobs(id) ON DELETE SET NULL;


--
-- Name: bulk_user_import_rows bulk_user_import_rows_import_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_user_import_rows
    ADD CONSTRAINT bulk_user_import_rows_import_id_fkey FOREIGN KEY (import_id) REFERENCES zvpn.bulk_user_imports(id) ON DELETE CASCADE;


--
-- Name: bulk_user_import_rows bulk_user_import_rows_ip_allocation_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_user_import_rows
    ADD CONSTRAINT bulk_user_import_rows_ip_allocation_id_fkey FOREIGN KEY (ip_allocation_id) REFERENCES zvpn.vpn_ip_allocations(id) ON DELETE SET NULL;


--
-- Name: bulk_user_import_rows bulk_user_import_rows_vpn_peer_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_user_import_rows
    ADD CONSTRAINT bulk_user_import_rows_vpn_peer_id_fkey FOREIGN KEY (vpn_peer_id) REFERENCES zvpn.vpn_peers(id) ON DELETE SET NULL;


--
-- Name: bulk_user_import_rows bulk_user_import_rows_vpn_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_user_import_rows
    ADD CONSTRAINT bulk_user_import_rows_vpn_user_id_fkey FOREIGN KEY (vpn_user_id) REFERENCES zvpn.vpn_users(id) ON DELETE SET NULL;


--
-- Name: bulk_user_imports bulk_user_imports_created_by_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.bulk_user_imports
    ADD CONSTRAINT bulk_user_imports_created_by_fkey FOREIGN KEY (created_by) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: config_revisions config_revisions_created_by_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.config_revisions
    ADD CONSTRAINT config_revisions_created_by_fkey FOREIGN KEY (created_by) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: console_sessions console_sessions_console_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.console_sessions
    ADD CONSTRAINT console_sessions_console_user_id_fkey FOREIGN KEY (console_user_id) REFERENCES zvpn.console_users(id) ON DELETE CASCADE;


--
-- Name: console_user_roles console_user_roles_console_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.console_user_roles
    ADD CONSTRAINT console_user_roles_console_user_id_fkey FOREIGN KEY (console_user_id) REFERENCES zvpn.console_users(id) ON DELETE CASCADE;


--
-- Name: console_user_roles console_user_roles_role_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.console_user_roles
    ADD CONSTRAINT console_user_roles_role_id_fkey FOREIGN KEY (role_id) REFERENCES zvpn.roles(id) ON DELETE CASCADE;


--
-- Name: contributors contributors_created_by_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.contributors
    ADD CONSTRAINT contributors_created_by_fkey FOREIGN KEY (created_by) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: contributors contributors_deleted_by_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.contributors
    ADD CONSTRAINT contributors_deleted_by_fkey FOREIGN KEY (deleted_by) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: health_samples health_samples_asset_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.health_samples
    ADD CONSTRAINT health_samples_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES zvpn.infrastructure_assets(id) ON DELETE CASCADE;


--
-- Name: mail_delivery_jobs mail_delivery_jobs_bulk_batch_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.mail_delivery_jobs
    ADD CONSTRAINT mail_delivery_jobs_bulk_batch_id_fkey FOREIGN KEY (bulk_batch_id) REFERENCES zvpn.bulk_csv_batches(id);


--
-- Name: mail_delivery_jobs mail_delivery_jobs_creation_job_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.mail_delivery_jobs
    ADD CONSTRAINT mail_delivery_jobs_creation_job_id_fkey FOREIGN KEY (creation_job_id) REFERENCES zvpn.controller_jobs(id);


--
-- Name: mail_delivery_jobs mail_delivery_jobs_vpn_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.mail_delivery_jobs
    ADD CONSTRAINT mail_delivery_jobs_vpn_user_id_fkey FOREIGN KEY (vpn_user_id) REFERENCES zvpn.vpn_users(id);


--
-- Name: peer_endpoint_events peer_endpoint_events_peer_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_endpoint_events
    ADD CONSTRAINT peer_endpoint_events_peer_id_fkey FOREIGN KEY (peer_id) REFERENCES zvpn.vpn_peers(id) ON DELETE RESTRICT;


--
-- Name: peer_live_metrics peer_live_metrics_peer_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_live_metrics
    ADD CONSTRAINT peer_live_metrics_peer_id_fkey FOREIGN KEY (peer_id) REFERENCES zvpn.vpn_peers(id) ON DELETE CASCADE;


--
-- Name: peer_one_time_credentials peer_one_time_credentials_peer_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_one_time_credentials
    ADD CONSTRAINT peer_one_time_credentials_peer_id_fkey FOREIGN KEY (peer_id) REFERENCES zvpn.vpn_peers(id) ON DELETE CASCADE;


--
-- Name: peer_runtime_state peer_runtime_state_peer_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_runtime_state
    ADD CONSTRAINT peer_runtime_state_peer_id_fkey FOREIGN KEY (peer_id) REFERENCES zvpn.vpn_peers(id) ON DELETE CASCADE;


--
-- Name: peer_usage_cursor peer_usage_cursor_peer_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_usage_cursor
    ADD CONSTRAINT peer_usage_cursor_peer_id_fkey FOREIGN KEY (peer_id) REFERENCES zvpn.vpn_peers(id) ON DELETE RESTRICT;


--
-- Name: peer_usage_daily peer_usage_daily_peer_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.peer_usage_daily
    ADD CONSTRAINT peer_usage_daily_peer_id_fkey FOREIGN KEY (peer_id) REFERENCES zvpn.vpn_peers(id) ON DELETE RESTRICT;


--
-- Name: policy_rules policy_rules_policy_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.policy_rules
    ADD CONSTRAINT policy_rules_policy_id_fkey FOREIGN KEY (policy_id) REFERENCES zvpn.access_policies(id) ON DELETE CASCADE;


--
-- Name: role_permissions role_permissions_permission_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.role_permissions
    ADD CONSTRAINT role_permissions_permission_id_fkey FOREIGN KEY (permission_id) REFERENCES zvpn.permissions(id) ON DELETE CASCADE;


--
-- Name: role_permissions role_permissions_role_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.role_permissions
    ADD CONSTRAINT role_permissions_role_id_fkey FOREIGN KEY (role_id) REFERENCES zvpn.roles(id) ON DELETE CASCADE;


--
-- Name: system_settings system_settings_updated_by_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.system_settings
    ADD CONSTRAINT system_settings_updated_by_fkey FOREIGN KEY (updated_by) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: vpn_ip_allocations vpn_ip_allocations_peer_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_ip_allocations
    ADD CONSTRAINT vpn_ip_allocations_peer_id_fkey FOREIGN KEY (peer_id) REFERENCES zvpn.vpn_peers(id) ON DELETE SET NULL;


--
-- Name: vpn_ip_allocations vpn_ip_allocations_pool_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_ip_allocations
    ADD CONSTRAINT vpn_ip_allocations_pool_id_fkey FOREIGN KEY (pool_id) REFERENCES zvpn.ip_pools(id) ON DELETE RESTRICT;


--
-- Name: vpn_peers vpn_peers_created_by_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_peers
    ADD CONSTRAINT vpn_peers_created_by_fkey FOREIGN KEY (created_by) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: vpn_peers vpn_peers_vpn_user_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_peers
    ADD CONSTRAINT vpn_peers_vpn_user_id_fkey FOREIGN KEY (vpn_user_id) REFERENCES zvpn.vpn_users(id) ON DELETE RESTRICT;


--
-- Name: vpn_sessions vpn_sessions_peer_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_sessions
    ADD CONSTRAINT vpn_sessions_peer_id_fkey FOREIGN KEY (peer_id) REFERENCES zvpn.vpn_peers(id) ON DELETE RESTRICT;


--
-- Name: vpn_sessions vpn_sessions_retention_extended_by_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_sessions
    ADD CONSTRAINT vpn_sessions_retention_extended_by_fkey FOREIGN KEY (retention_extended_by) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: vpn_users vpn_users_access_expiry_actor_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_users
    ADD CONSTRAINT vpn_users_access_expiry_actor_id_fkey FOREIGN KEY (access_expiry_actor_id) REFERENCES zvpn.console_users(id);


--
-- Name: vpn_users vpn_users_access_expiry_operation_id_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_users
    ADD CONSTRAINT vpn_users_access_expiry_operation_id_fkey FOREIGN KEY (access_expiry_operation_id) REFERENCES zvpn.bulk_operations(id);


--
-- Name: vpn_users vpn_users_created_by_fkey; Type: FK CONSTRAINT; Schema: zvpn; Owner: -
--

ALTER TABLE ONLY zvpn.vpn_users
    ADD CONSTRAINT vpn_users_created_by_fkey FOREIGN KEY (created_by) REFERENCES zvpn.console_users(id) ON DELETE SET NULL;


--
-- Name: SCHEMA zvpn; Type: ACL; Schema: -; Owner: -
--

GRANT USAGE ON SCHEMA zvpn TO zvpn_app;
GRANT USAGE ON SCHEMA zvpn TO zvpn_controller;
GRANT USAGE ON SCHEMA zvpn TO zvpn_metrics;


--
-- Name: TABLE access_disable_notifications; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.access_disable_notifications TO zvpn_app;


--
-- Name: TABLE access_expiry_reminders; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.access_expiry_reminders TO zvpn_app;


--
-- Name: TABLE access_extension_confirmations; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.access_extension_confirmations TO zvpn_app;


--
-- Name: TABLE access_policies; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.access_policies TO zvpn_app;
GRANT SELECT,INSERT ON TABLE zvpn.access_policies TO zvpn_controller;


--
-- Name: COLUMN access_policies.policy_name; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(policy_name) ON TABLE zvpn.access_policies TO zvpn_controller;


--
-- Name: COLUMN access_policies.tunnel_mode; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(tunnel_mode) ON TABLE zvpn.access_policies TO zvpn_controller;


--
-- Name: COLUMN access_policies.default_action; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(default_action) ON TABLE zvpn.access_policies TO zvpn_controller;


--
-- Name: COLUMN access_policies.updated_at; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(updated_at) ON TABLE zvpn.access_policies TO zvpn_controller;


--
-- Name: TABLE after_hours_alert_mail; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.after_hours_alert_mail TO zvpn_app;


--
-- Name: TABLE after_hours_alert_state; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.after_hours_alert_state TO zvpn_app;


--
-- Name: TABLE after_hours_digest_mail; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.after_hours_digest_mail TO zvpn_app;


--
-- Name: TABLE audit_events; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT ON TABLE zvpn.audit_events TO zvpn_app;
GRANT SELECT,INSERT ON TABLE zvpn.audit_events TO zvpn_controller;


--
-- Name: TABLE bandwidth_samples; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT ON TABLE zvpn.bandwidth_samples TO zvpn_app;
GRANT SELECT,INSERT ON TABLE zvpn.bandwidth_samples TO zvpn_metrics;


--
-- Name: TABLE bulk_config_archive; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE zvpn.bulk_config_archive TO zvpn_app;


--
-- Name: TABLE bulk_csv_batches; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE zvpn.bulk_csv_batches TO zvpn_app;


--
-- Name: TABLE bulk_csv_rows; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE zvpn.bulk_csv_rows TO zvpn_app;


--
-- Name: TABLE bulk_operation_items; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.bulk_operation_items TO zvpn_app;
GRANT SELECT,UPDATE ON TABLE zvpn.bulk_operation_items TO zvpn_controller;


--
-- Name: TABLE bulk_operations; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.bulk_operations TO zvpn_app;
GRANT SELECT,UPDATE ON TABLE zvpn.bulk_operations TO zvpn_controller;


--
-- Name: TABLE bulk_user_import_rows; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.bulk_user_import_rows TO zvpn_app;
GRANT SELECT,UPDATE ON TABLE zvpn.bulk_user_import_rows TO zvpn_controller;


--
-- Name: TABLE bulk_user_imports; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.bulk_user_imports TO zvpn_app;
GRANT SELECT,UPDATE ON TABLE zvpn.bulk_user_imports TO zvpn_controller;


--
-- Name: TABLE config_revisions; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT ON TABLE zvpn.config_revisions TO zvpn_app;
GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.config_revisions TO zvpn_controller;


--
-- Name: TABLE console_sessions; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT ON TABLE zvpn.console_sessions TO zvpn_app;


--
-- Name: COLUMN console_sessions.auth_version; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(auth_version) ON TABLE zvpn.console_sessions TO zvpn_app;


--
-- Name: COLUMN console_sessions.last_seen_at; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(last_seen_at) ON TABLE zvpn.console_sessions TO zvpn_app;


--
-- Name: COLUMN console_sessions.idle_expires_at; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(idle_expires_at) ON TABLE zvpn.console_sessions TO zvpn_app;


--
-- Name: COLUMN console_sessions.revoked_at; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(revoked_at) ON TABLE zvpn.console_sessions TO zvpn_app;


--
-- Name: COLUMN console_sessions.revoke_reason; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(revoke_reason) ON TABLE zvpn.console_sessions TO zvpn_app;


--
-- Name: TABLE console_user_roles; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,DELETE ON TABLE zvpn.console_user_roles TO zvpn_app;


--
-- Name: TABLE console_users; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT ON TABLE zvpn.console_users TO zvpn_app;


--
-- Name: COLUMN console_users.display_name; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(display_name) ON TABLE zvpn.console_users TO zvpn_app;


--
-- Name: COLUMN console_users.email; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(email) ON TABLE zvpn.console_users TO zvpn_app;


--
-- Name: COLUMN console_users.password_hash; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(password_hash) ON TABLE zvpn.console_users TO zvpn_app;


--
-- Name: COLUMN console_users.status; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(status) ON TABLE zvpn.console_users TO zvpn_app;


--
-- Name: COLUMN console_users.failed_login_count; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(failed_login_count) ON TABLE zvpn.console_users TO zvpn_app;


--
-- Name: COLUMN console_users.locked_until; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(locked_until) ON TABLE zvpn.console_users TO zvpn_app;


--
-- Name: COLUMN console_users.last_login_at; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(last_login_at) ON TABLE zvpn.console_users TO zvpn_app;


--
-- Name: COLUMN console_users.auth_version; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(auth_version) ON TABLE zvpn.console_users TO zvpn_app;


--
-- Name: COLUMN console_users.password_changed_at; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(password_changed_at) ON TABLE zvpn.console_users TO zvpn_app;


--
-- Name: COLUMN console_users.must_change_password; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(must_change_password) ON TABLE zvpn.console_users TO zvpn_app;


--
-- Name: TABLE contributors; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.contributors TO zvpn_app;


--
-- Name: SEQUENCE contributors_position_seq; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,USAGE ON SEQUENCE zvpn.contributors_position_seq TO zvpn_app;


--
-- Name: TABLE controller_jobs; Type: ACL; Schema: zvpn; Owner: -
--

GRANT INSERT ON TABLE zvpn.controller_jobs TO zvpn_app;
GRANT SELECT,UPDATE ON TABLE zvpn.controller_jobs TO zvpn_controller;


--
-- Name: COLUMN controller_jobs.id; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(id) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: COLUMN controller_jobs.job_type; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(job_type) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: COLUMN controller_jobs.resource_type; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(resource_type) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: COLUMN controller_jobs.resource_id; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(resource_id) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: COLUMN controller_jobs.payload; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(payload) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: COLUMN controller_jobs.status; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(status) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: COLUMN controller_jobs.attempts; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(attempts) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: COLUMN controller_jobs.max_attempts; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(max_attempts) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: COLUMN controller_jobs.available_at; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(available_at) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: COLUMN controller_jobs.started_at; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(started_at) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: COLUMN controller_jobs.finished_at; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(finished_at) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: COLUMN controller_jobs.created_at; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(created_at) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: COLUMN controller_jobs.updated_at; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT(updated_at) ON TABLE zvpn.controller_jobs TO zvpn_app;


--
-- Name: TABLE health_samples; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT ON TABLE zvpn.health_samples TO zvpn_app;
GRANT SELECT,INSERT ON TABLE zvpn.health_samples TO zvpn_metrics;


--
-- Name: TABLE infrastructure_assets; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT ON TABLE zvpn.infrastructure_assets TO zvpn_app;
GRANT SELECT ON TABLE zvpn.infrastructure_assets TO zvpn_metrics;


--
-- Name: TABLE ip_location_cache; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT ON TABLE zvpn.ip_location_cache TO zvpn_app;
GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.ip_location_cache TO zvpn_controller;


--
-- Name: TABLE ip_pools; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT ON TABLE zvpn.ip_pools TO zvpn_app;
GRANT SELECT ON TABLE zvpn.ip_pools TO zvpn_controller;


--
-- Name: TABLE mail_delivery_jobs; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.mail_delivery_jobs TO zvpn_app;


--
-- Name: TABLE mail_sender_control; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,UPDATE ON TABLE zvpn.mail_sender_control TO zvpn_app;


--
-- Name: TABLE peer_endpoint_events; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT ON TABLE zvpn.peer_endpoint_events TO zvpn_app;
GRANT SELECT,INSERT ON TABLE zvpn.peer_endpoint_events TO zvpn_controller;


--
-- Name: SEQUENCE peer_endpoint_events_id_seq; Type: ACL; Schema: zvpn; Owner: -
--

GRANT USAGE ON SEQUENCE zvpn.peer_endpoint_events_id_seq TO zvpn_controller;


--
-- Name: TABLE peer_live_metrics; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT ON TABLE zvpn.peer_live_metrics TO zvpn_app;
GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.peer_live_metrics TO zvpn_controller;


--
-- Name: TABLE peer_one_time_credentials; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE zvpn.peer_one_time_credentials TO zvpn_controller;
GRANT SELECT,UPDATE ON TABLE zvpn.peer_one_time_credentials TO zvpn_app;


--
-- Name: TABLE peer_runtime_state; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT ON TABLE zvpn.peer_runtime_state TO zvpn_app;
GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.peer_runtime_state TO zvpn_controller;
GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.peer_runtime_state TO zvpn_metrics;


--
-- Name: TABLE peer_usage_cursor; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.peer_usage_cursor TO zvpn_controller;
GRANT SELECT ON TABLE zvpn.peer_usage_cursor TO zvpn_app;


--
-- Name: TABLE peer_usage_daily; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.peer_usage_daily TO zvpn_controller;
GRANT SELECT ON TABLE zvpn.peer_usage_daily TO zvpn_app;


--
-- Name: TABLE permissions; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT ON TABLE zvpn.permissions TO zvpn_app;


--
-- Name: TABLE policy_rules; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE zvpn.policy_rules TO zvpn_app;
GRANT SELECT,INSERT,DELETE ON TABLE zvpn.policy_rules TO zvpn_controller;


--
-- Name: TABLE role_permissions; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,DELETE ON TABLE zvpn.role_permissions TO zvpn_app;


--
-- Name: TABLE roles; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT ON TABLE zvpn.roles TO zvpn_app;


--
-- Name: COLUMN roles.role_name; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(role_name) ON TABLE zvpn.roles TO zvpn_app;


--
-- Name: COLUMN roles.description; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(description) ON TABLE zvpn.roles TO zvpn_app;


--
-- Name: TABLE schema_migrations; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT ON TABLE zvpn.schema_migrations TO zvpn_app;


--
-- Name: TABLE system_settings; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.system_settings TO zvpn_app;
GRANT SELECT ON TABLE zvpn.system_settings TO zvpn_controller;


--
-- Name: TABLE vpn_ip_allocations; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.vpn_ip_allocations TO zvpn_app;
GRANT SELECT,UPDATE ON TABLE zvpn.vpn_ip_allocations TO zvpn_controller;


--
-- Name: TABLE vpn_peers; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.vpn_peers TO zvpn_app;
GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.vpn_peers TO zvpn_controller;
GRANT SELECT ON TABLE zvpn.vpn_peers TO zvpn_metrics;


--
-- Name: COLUMN vpn_peers.desired_state; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(desired_state) ON TABLE zvpn.vpn_peers TO zvpn_app;


--
-- Name: TABLE vpn_sessions; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,UPDATE ON TABLE zvpn.vpn_sessions TO zvpn_app;
GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.vpn_sessions TO zvpn_controller;


--
-- Name: TABLE vpn_users; Type: ACL; Schema: zvpn; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE zvpn.vpn_users TO zvpn_app;
GRANT SELECT,UPDATE ON TABLE zvpn.vpn_users TO zvpn_controller;


--
-- Name: COLUMN vpn_users.status; Type: ACL; Schema: zvpn; Owner: -
--

GRANT UPDATE(status) ON TABLE zvpn.vpn_users TO zvpn_app;


--
-- PostgreSQL database dump complete
--

\unrestrict HubMOSO8WZUdYaUr6aPVN4R4TXsVcYb3lH9FL0Gb1ypc7p0i1iYwehcVKfYfr4D
