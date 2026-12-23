SELECT RecallID AS recall_id, RecallNumber AS recall_number, left(RecallDate::VARCHAR, 10) AS recalled_on, coalesce(nullif(Title, ''), Description) AS title,
       list_aggregate([p.Name FOR p IN Products], 'string_agg', '; ') AS product, list_aggregate([p.NumberOfUnits FOR p IN Products], 'string_agg', '; ') AS units,
       list_aggregate([h.Name FOR h IN Hazards], 'string_agg', '; ') AS hazard, list_aggregate([r.Name FOR r IN Remedies], 'string_agg', '; ') AS remedy,
       Description AS description, URL AS link
FROM raw
