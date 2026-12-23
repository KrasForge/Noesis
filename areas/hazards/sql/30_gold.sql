SELECT id AS event_id, replace(time, 'Z', '') AS happened_at, mag AS magnitude, magType AS magnitude_kind, depth, longitude, latitude, place, status,
       replace(updated, 'Z', '') AS updated_at
FROM raw
