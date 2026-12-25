SELECT * FROM gold WHERE NOT regexp_full_match(feature_code, '[0-9]+[A-Z]');
