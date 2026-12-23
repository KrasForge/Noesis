SELECT geo AS country, crops AS crop, strucpro AS measure,
       TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS value, OBS_FLAG AS flag
FROM raw
