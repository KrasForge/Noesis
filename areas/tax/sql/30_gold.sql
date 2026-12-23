SELECT geo AS country, na_item AS tax,
       TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS revenue, OBS_FLAG AS flag
FROM raw
