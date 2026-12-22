--
-- PostgreSQL database dump
--

\restrict lCBLs17zCG7dGGPQKIlYrzwZQ0X5bzWEYBuBfq5hWO349kjHaateMFrBUxZ3kdy

-- Dumped from database version 17.11 (Debian 17.11-1.pgdg13+2)
-- Dumped by pg_dump version 17.11 (Debian 17.11-1.pgdg13+2)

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
-- Name: public; Type: SCHEMA; Schema: -; Owner: -
--

CREATE SCHEMA public;


--
-- Name: wazuh_ssh_threshold_met(bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.wazuh_ssh_threshold_met(anchor_event_id bigint) RETURNS boolean
    LANGUAGE sql STABLE
    AS $$
    WITH anchor AS (
        SELECT event_id, source_ip, reported_at
        FROM public.events
        WHERE event_id = anchor_event_id
          AND event_source = 'WAZUH_MANAGER'
          AND event_type = 'SSH_AUTH_FAILED'
          AND is_simulated IS FALSE
    ),
    failures AS (
        SELECT f.event_id, f.event_key, f.source_ip, f.reported_at,
               f.raw_message::jsonb AS alert
        FROM anchor AS a
        JOIN public.events AS f
          ON f.source_ip = a.source_ip
         AND f.reported_at BETWEEN a.reported_at - interval '60 seconds'
                               AND a.reported_at
        WHERE f.event_source = 'WAZUH_MANAGER'
          AND f.event_type = 'SSH_AUTH_FAILED'
          AND f.is_simulated IS FALSE
    ),
    matched AS (
        SELECT f.event_id, f.event_key
        FROM failures AS f
        CROSS JOIN LATERAL (
            SELECT count(*) AS session_count,
                   min(c.raw_message::jsonb #>> '{data,dstip}') AS dst_ip
            FROM public.events AS c
            WHERE c.event_source = 'WAZUH_MANAGER'
              AND c.event_type = 'SSH_CONNECTION'
              AND c.is_simulated IS FALSE
              AND c.source_ip = f.source_ip
              AND c.reported_at BETWEEN f.reported_at - interval '5 minutes'
                                    AND f.reported_at
              AND c.raw_message::jsonb #>> '{rule,id}' = '100002'
              AND c.raw_message::jsonb #>> '{agent,id}' = '001'
              AND c.raw_message::jsonb #>> '{agent,name}' = 'DMZ-Server'
              AND c.raw_message::jsonb #>> '{data,dstport}' = '22'
              AND c.raw_message::jsonb #>> '{data,srcport}'
                  = f.alert #>> '{data,srcport}'
              AND substring(c.raw_message::jsonb ->> 'full_log'
                            FROM 'sshd-session\[([0-9]+)\]:')
                  = substring(f.alert ->> 'full_log'
                              FROM 'sshd-session\[([0-9]+)\]:')
        ) AS s
        WHERE f.alert #>> '{rule,id}' = '5760'
          AND f.alert #>> '{agent,id}' = '001'
          AND f.alert #>> '{agent,name}' = 'DMZ-Server'
          AND s.session_count = 1
          AND s.dst_ip = '192.168.50.10'
    )
    SELECT count(DISTINCT event_key) >= 3
       AND coalesce(bool_or(event_id = anchor_event_id), false)
    FROM matched;
$$;


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: actuator_actions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.actuator_actions (
    action_id bigint NOT NULL,
    incident_id bigint NOT NULL,
    action_at timestamp with time zone NOT NULL,
    switch_name text NOT NULL,
    port_name text NOT NULL,
    action text NOT NULL,
    mode text NOT NULL,
    target_vlan integer,
    actuator_status text NOT NULL,
    verified boolean NOT NULL,
    reason text,
    source_ref text NOT NULL,
    source_record text NOT NULL,
    claim_mapping_id bigint,
    CONSTRAINT actuator_actions_target_vlan_check CHECK (((target_vlan >= 1) AND (target_vlan <= 4094)))
);


--
-- Name: actuator_actions_action_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.actuator_actions ALTER COLUMN action_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.actuator_actions_action_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: endpoint_mappings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.endpoint_mappings (
    mapping_id bigint NOT NULL,
    endpoint_name text NOT NULL,
    endpoint_ip inet,
    endpoint_mac text,
    port_id bigint NOT NULL,
    source_note text NOT NULL,
    last_verified_at timestamp with time zone,
    valid_until timestamp with time zone,
    is_active boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT endpoint_mappings_active_requires_review CHECK (((NOT is_active) OR (last_verified_at IS NOT NULL))),
    CONSTRAINT endpoint_mappings_has_identifier CHECK (((endpoint_ip IS NOT NULL) OR (endpoint_mac IS NOT NULL))),
    CONSTRAINT endpoint_mappings_ipv4_only CHECK (((endpoint_ip IS NULL) OR (family(endpoint_ip) = 4))),
    CONSTRAINT endpoint_mappings_mac_format CHECK (((endpoint_mac IS NULL) OR (endpoint_mac ~ '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$'::text))),
    CONSTRAINT endpoint_mappings_name_not_blank CHECK ((btrim(endpoint_name) <> ''::text)),
    CONSTRAINT endpoint_mappings_source_not_blank CHECK ((btrim(source_note) <> ''::text)),
    CONSTRAINT endpoint_mappings_validity_order CHECK (((valid_until IS NULL) OR ((last_verified_at IS NOT NULL) AND (valid_until > last_verified_at))))
);


--
-- Name: endpoint_mappings_mapping_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.endpoint_mappings ALTER COLUMN mapping_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.endpoint_mappings_mapping_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.events (
    event_id bigint NOT NULL,
    event_source text NOT NULL,
    event_key text NOT NULL,
    source_device_id bigint,
    event_type text NOT NULL,
    source_ip inet,
    source_mac text,
    reported_at timestamp with time zone,
    received_at timestamp with time zone DEFAULT now() NOT NULL,
    raw_message text NOT NULL,
    is_simulated boolean DEFAULT false NOT NULL,
    failures_60s integer,
    risk_score smallint,
    risk_level text,
    risk_version text,
    CONSTRAINT events_failures_60s_valid CHECK ((failures_60s >= 0)),
    CONSTRAINT events_ipv4_only CHECK (((source_ip IS NULL) OR (family(source_ip) = 4))),
    CONSTRAINT events_key_not_blank CHECK ((btrim(event_key) <> ''::text)),
    CONSTRAINT events_mac_format CHECK (((source_mac IS NULL) OR (source_mac ~ '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$'::text))),
    CONSTRAINT events_message_not_blank CHECK ((btrim(raw_message) <> ''::text)),
    CONSTRAINT events_risk_level_valid CHECK ((risk_level = ANY (ARRAY['LOW'::text, 'MEDIUM'::text, 'HIGH'::text, 'CRITICAL'::text, 'REVIEW'::text]))),
    CONSTRAINT events_risk_score_valid CHECK (((risk_score >= 0) AND (risk_score <= 100))),
    CONSTRAINT events_source_not_blank CHECK ((btrim(event_source) <> ''::text)),
    CONSTRAINT events_type_not_blank CHECK ((btrim(event_type) <> ''::text))
);


--
-- Name: events_event_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.events ALTER COLUMN event_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.events_event_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: incidents; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.incidents (
    incident_id bigint NOT NULL,
    event_id bigint NOT NULL,
    mapping_id bigint,
    mode text DEFAULT 'OBSERVE'::text NOT NULL,
    decision text DEFAULT 'PENDING'::text NOT NULL,
    status text DEFAULT 'NEW'::text NOT NULL,
    decision_reason text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    decided_at timestamp with time zone,
    closed_at timestamp with time zone,
    CONSTRAINT incidents_candidate_requires_mapping CHECK (((decision <> 'WOULD_QUARANTINE'::text) OR (mapping_id IS NOT NULL))),
    CONSTRAINT incidents_closed_time CHECK ((((status = 'CLOSED'::text) AND (closed_at IS NOT NULL)) OR ((status <> 'CLOSED'::text) AND (closed_at IS NULL)))),
    CONSTRAINT incidents_decision_time CHECK ((((decision = 'PENDING'::text) AND (decided_at IS NULL)) OR ((decision <> 'PENDING'::text) AND (decided_at IS NOT NULL)))),
    CONSTRAINT incidents_decision_valid CHECK ((decision = ANY (ARRAY['PENDING'::text, 'ALERT_ONLY'::text, 'DENY'::text, 'WOULD_QUARANTINE'::text]))),
    CONSTRAINT incidents_mode_valid CHECK ((mode = ANY (ARRAY['OBSERVE'::text, 'DRY_RUN'::text]))),
    CONSTRAINT incidents_reason_not_blank CHECK ((btrim(decision_reason) <> ''::text)),
    CONSTRAINT incidents_status_valid CHECK ((status = ANY (ARRAY['NEW'::text, 'REVIEWED'::text, 'CLOSED'::text])))
);


--
-- Name: incidents_incident_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.incidents ALTER COLUMN incident_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.incidents_incident_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: network_devices; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.network_devices (
    device_id bigint NOT NULL,
    hostname text NOT NULL,
    management_ip inet NOT NULL,
    device_role text DEFAULT 'SWITCH'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT network_devices_hostname_not_blank CHECK ((btrim(hostname) <> ''::text)),
    CONSTRAINT network_devices_ipv4_only CHECK ((family(management_ip) = 4)),
    CONSTRAINT network_devices_role_valid CHECK ((device_role = ANY (ARRAY['SWITCH'::text, 'ROUTER'::text])))
);


--
-- Name: network_devices_device_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.network_devices ALTER COLUMN device_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.network_devices_device_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: switch_ports; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.switch_ports (
    port_id bigint NOT NULL,
    device_id bigint NOT NULL,
    port_name text NOT NULL,
    port_type text NOT NULL,
    policy_status text DEFAULT 'UNKNOWN'::text NOT NULL,
    description text,
    CONSTRAINT switch_ports_eligible_must_be_access CHECK (((policy_status <> 'ELIGIBLE'::text) OR (port_type = 'ACCESS'::text))),
    CONSTRAINT switch_ports_name_not_blank CHECK ((btrim(port_name) <> ''::text)),
    CONSTRAINT switch_ports_policy_valid CHECK ((policy_status = ANY (ARRAY['PROTECTED'::text, 'ELIGIBLE'::text, 'UNKNOWN'::text]))),
    CONSTRAINT switch_ports_type_valid CHECK ((port_type = ANY (ARRAY['ACCESS'::text, 'TRUNK'::text, 'ROUTED'::text, 'UNKNOWN'::text])))
);


--
-- Name: protected_ports; Type: VIEW; Schema: public; Owner: -
--

CREATE VIEW public.protected_ports AS
 SELECT port_id,
    device_id,
    port_name,
    port_type,
    description
   FROM public.switch_ports
  WHERE (policy_status = 'PROTECTED'::text);


--
-- Name: quarantine_eligible_ports; Type: VIEW; Schema: public; Owner: -
--

CREATE VIEW public.quarantine_eligible_ports AS
 SELECT port_id,
    device_id,
    port_name,
    port_type,
    description
   FROM public.switch_ports
  WHERE ((policy_status = 'ELIGIBLE'::text) AND (port_type = 'ACCESS'::text));


--
-- Name: snmp_interface_samples; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.snmp_interface_samples (
    source_file text NOT NULL,
    sample_no integer NOT NULL,
    polled_at timestamp with time zone NOT NULL,
    device_host inet NOT NULL,
    if_index integer NOT NULL,
    sys_name text,
    if_name text,
    poll_result text NOT NULL,
    admin_status smallint,
    oper_status smallint,
    uptime_ticks bigint,
    gap_s integer,
    last_ok_at timestamp with time zone,
    CONSTRAINT snmp_interface_samples_if_index_check CHECK ((if_index > 0)),
    CONSTRAINT snmp_interface_samples_sample_no_check CHECK ((sample_no > 0))
);


--
-- Name: switch_ports_port_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.switch_ports ALTER COLUMN port_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.switch_ports_port_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: actuator_actions actuator_actions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.actuator_actions
    ADD CONSTRAINT actuator_actions_pkey PRIMARY KEY (action_id);


--
-- Name: actuator_actions actuator_actions_source_ref_source_record_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.actuator_actions
    ADD CONSTRAINT actuator_actions_source_ref_source_record_key UNIQUE (source_ref, source_record);


--
-- Name: endpoint_mappings endpoint_mappings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.endpoint_mappings
    ADD CONSTRAINT endpoint_mappings_pkey PRIMARY KEY (mapping_id);


--
-- Name: events events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.events
    ADD CONSTRAINT events_pkey PRIMARY KEY (event_id);


--
-- Name: events events_source_key_unique; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.events
    ADD CONSTRAINT events_source_key_unique UNIQUE (event_source, event_key);


--
-- Name: incidents incidents_event_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.incidents
    ADD CONSTRAINT incidents_event_id_key UNIQUE (event_id);


--
-- Name: incidents incidents_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.incidents
    ADD CONSTRAINT incidents_pkey PRIMARY KEY (incident_id);


--
-- Name: network_devices network_devices_hostname_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_devices
    ADD CONSTRAINT network_devices_hostname_key UNIQUE (hostname);


--
-- Name: network_devices network_devices_management_ip_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_devices
    ADD CONSTRAINT network_devices_management_ip_key UNIQUE (management_ip);


--
-- Name: network_devices network_devices_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.network_devices
    ADD CONSTRAINT network_devices_pkey PRIMARY KEY (device_id);


--
-- Name: snmp_interface_samples snmp_interface_samples_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.snmp_interface_samples
    ADD CONSTRAINT snmp_interface_samples_pkey PRIMARY KEY (source_file, sample_no);


--
-- Name: switch_ports switch_ports_device_name_unique; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.switch_ports
    ADD CONSTRAINT switch_ports_device_name_unique UNIQUE (device_id, port_name);


--
-- Name: switch_ports switch_ports_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.switch_ports
    ADD CONSTRAINT switch_ports_pkey PRIMARY KEY (port_id);


--
-- Name: endpoint_mappings_active_ip_uq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX endpoint_mappings_active_ip_uq ON public.endpoint_mappings USING btree (endpoint_ip) WHERE (is_active AND (endpoint_ip IS NOT NULL));


--
-- Name: endpoint_mappings_active_mac_uq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX endpoint_mappings_active_mac_uq ON public.endpoint_mappings USING btree (endpoint_mac) WHERE (is_active AND (endpoint_mac IS NOT NULL));


--
-- Name: endpoint_mappings_active_name_uq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX endpoint_mappings_active_name_uq ON public.endpoint_mappings USING btree (endpoint_name) WHERE is_active;


--
-- Name: endpoint_mappings_active_port_uq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX endpoint_mappings_active_port_uq ON public.endpoint_mappings USING btree (port_id) WHERE is_active;


--
-- Name: events_received_at_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX events_received_at_idx ON public.events USING btree (received_at DESC);


--
-- Name: incidents_status_created_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX incidents_status_created_idx ON public.incidents USING btree (status, created_at DESC);


--
-- Name: actuator_actions actuator_actions_claim_mapping_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.actuator_actions
    ADD CONSTRAINT actuator_actions_claim_mapping_id_fkey FOREIGN KEY (claim_mapping_id) REFERENCES public.endpoint_mappings(mapping_id);


--
-- Name: actuator_actions actuator_actions_incident_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.actuator_actions
    ADD CONSTRAINT actuator_actions_incident_id_fkey FOREIGN KEY (incident_id) REFERENCES public.incidents(incident_id);


--
-- Name: endpoint_mappings endpoint_mappings_port_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.endpoint_mappings
    ADD CONSTRAINT endpoint_mappings_port_id_fkey FOREIGN KEY (port_id) REFERENCES public.switch_ports(port_id) ON DELETE RESTRICT;


--
-- Name: events events_source_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.events
    ADD CONSTRAINT events_source_device_id_fkey FOREIGN KEY (source_device_id) REFERENCES public.network_devices(device_id) ON DELETE RESTRICT;


--
-- Name: incidents incidents_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.incidents
    ADD CONSTRAINT incidents_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(event_id) ON DELETE RESTRICT;


--
-- Name: incidents incidents_mapping_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.incidents
    ADD CONSTRAINT incidents_mapping_id_fkey FOREIGN KEY (mapping_id) REFERENCES public.endpoint_mappings(mapping_id) ON DELETE RESTRICT;


--
-- Name: switch_ports switch_ports_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.switch_ports
    ADD CONSTRAINT switch_ports_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.network_devices(device_id) ON DELETE RESTRICT;


--
-- PostgreSQL database dump complete
--

\unrestrict lCBLs17zCG7dGGPQKIlYrzwZQ0X5bzWEYBuBfq5hWO349kjHaateMFrBUxZ3kdy

