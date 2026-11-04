-- A device is a machine on another network that reports its own public
-- address to ddnser. Records bound to a device take their A/AAAA value from it.
CREATE TABLE devices (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    token_hash TEXT NOT NULL,
    ipv4 TEXT,
    ipv6 TEXT,
    last_seen_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE records
    ADD COLUMN device_id BIGINT REFERENCES devices (id) ON DELETE RESTRICT,
    DROP CONSTRAINT records_check,
    ADD CONSTRAINT records_value_check CHECK (
        value IS NOT NULL
        OR record_type = 'A'
        OR (record_type = 'AAAA' AND device_id IS NOT NULL)
    ),
    ADD CONSTRAINT records_device_check CHECK (
        device_id IS NULL OR (record_type IN ('A', 'AAAA') AND value IS NULL)
    );
