SELECT * FROM gold WHERE NOT regexp_full_match(cve, 'CVE-\d{4}-\d{4,}');
SELECT * FROM gold WHERE ransomware NOT IN ('Known', 'Unknown');
