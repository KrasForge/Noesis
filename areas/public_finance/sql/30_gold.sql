SELECT geo AS country, na_item AS item, unit,
       TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS value, OBS_FLAG AS flag
FROM raw
