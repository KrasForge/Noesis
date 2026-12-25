SELECT row_number() OVER () AS entry, "Commodity" AS commodity, "Section" AS section, "Country" AS country, "Statistics" AS statistic, "Statistics_detail" AS detail,
       "Unit" AS unit, "Year" AS year, try_cast(replace("Value", ',', '') AS DOUBLE) AS value, "Value" AS value_text, "Is critical mineral 2025" AS critical, "Notes" AS notes
FROM raw
