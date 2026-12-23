SELECT Year AS year, nullif(Jan, '***') AS jan, nullif(Feb, '***') AS feb, nullif(Mar, '***') AS mar, nullif(Apr, '***') AS apr, nullif(May, '***') AS may, nullif(Jun, '***') AS jun,
       nullif(Jul, '***') AS jul, nullif(Aug, '***') AS aug, nullif(Sep, '***') AS sep, nullif(Oct, '***') AS oct, nullif(Nov, '***') AS nov, nullif("Dec", '***') AS dec, nullif("J-D", '***') AS annual
FROM raw
