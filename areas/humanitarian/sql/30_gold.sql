SELECT country_id, year || '-01-01' AS year, country, iso_code, refugees, asylum_seekers, internally_displaced, returned_refugees, returned_displaced,
       stateless, others
FROM raw
