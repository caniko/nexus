CREATE INDEX live_values_public_cursor ON live_values (track_id COLLATE "C", key COLLATE "C")
    WHERE is_public AND payload_within_budget;
