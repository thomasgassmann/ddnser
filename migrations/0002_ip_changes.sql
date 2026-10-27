CREATE TABLE ip_changes (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ipv4 TEXT NOT NULL,
    since TIMESTAMPTZ NOT NULL
);

-- Keep the history that sync_runs still holds.
INSERT INTO ip_changes (ipv4, since)
SELECT ipv4, started_at FROM (
    SELECT ipv4, started_at, id,
           LAG(ipv4) OVER (ORDER BY finished_at, id) AS previous
    FROM sync_runs WHERE ipv4 IS NOT NULL
) runs
WHERE previous IS DISTINCT FROM ipv4
ORDER BY started_at, id;
