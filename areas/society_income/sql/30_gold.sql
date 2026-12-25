SELECT geo AS country,
       TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS gini, OBS_FLAG AS flag
FROM raw
