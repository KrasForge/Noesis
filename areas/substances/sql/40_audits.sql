SELECT * FROM gold WHERE NOT regexp_full_match(cas_number, '\d{2,7}-\d{2}-\d');
