SELECT * FROM gold WHERE level NOT IN ('family', 'language', 'dialect');
SELECT * FROM gold WHERE NOT regexp_full_match(code, '[a-z0-9]{4}[0-9]{4}');
SELECT * FROM gold WHERE latitude NOT BETWEEN -90 AND 90 OR longitude NOT BETWEEN -180 AND 180;
