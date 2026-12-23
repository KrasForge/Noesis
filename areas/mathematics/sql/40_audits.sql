SELECT * FROM gold WHERE NOT regexp_full_match(sequence, 'A\d{6,}');
