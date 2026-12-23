SELECT * FROM gold WHERE length(code) <> 3;
SELECT * FROM gold WHERE scope NOT IN ('I', 'M', 'S');
