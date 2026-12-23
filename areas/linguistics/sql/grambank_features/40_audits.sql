SELECT * FROM gold WHERE value_code NOT BETWEEN 0 AND 3;
SELECT * FROM gold WHERE (value_code IS NULL) <> (value IS NULL);
