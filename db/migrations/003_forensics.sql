-- Forensic search (GET /forensics/search) by destination IP and by event hash in under 2 s.
CREATE INDEX IF NOT EXISTS events_dst_ip    ON events (dst_ip_pseudo, received_at DESC);
CREATE INDEX IF NOT EXISTS events_leaf_hash ON events USING hash (leaf_hash);
