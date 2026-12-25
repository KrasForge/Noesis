SELECT
    uuid AS statement_id,
    platform_uid,
    platform_name,
    category,
    decision_ground,
    nullif(decision_visibility, '') AS decision_visibility,
    nullif(decision_account, '') AS decision_account,
    nullif(account_type, '') AS account_type,
    nullif(content_type, '') AS content_type,
    nullif(content_language, '') AS content_language,
    nullif(territorial_scope, '') AS territorial_scope,
    nullif(source_type, '') AS source_type,
    nullif(automated_detection, '') AS automated_detection,
    nullif(automated_decision, '') AS automated_decision,
    TRY_CAST(nullif(content_date, '') AS DATE) AS content_date,
    CAST(application_date AS DATE) AS application_date,
    CAST(created_at AS TIMESTAMP) AS created_at
FROM raw
