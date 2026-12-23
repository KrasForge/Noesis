SELECT geo AS country, unit, facility AS kind, hlthcare AS care,
       TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS beds, OBS_FLAG AS flag
FROM raw
