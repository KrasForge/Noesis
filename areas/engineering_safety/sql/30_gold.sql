SELECT nhtsa_id AS recall_id, coalesce(component, '') AS component, row_number() OVER (PARTITION BY nhtsa_id, component ORDER BY manufacturer, subject, mfr_campaign_number) AS entry,
       left(report_received_date, 10) AS received_on, manufacturer, subject, recall_type AS kind, potentially_affected AS affected,
       defect_summary AS defect, consequence_summary AS consequence, corrective_action AS remedy, do_not_drive
FROM raw
