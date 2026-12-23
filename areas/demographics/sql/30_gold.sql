SELECT geo AS country, indic_de AS indicator,
       TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS value, OBS_FLAG AS flag
FROM raw
