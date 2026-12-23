SELECT geo AS country,
       TIME_PERIOD || '-01' AS month, OBS_VALUE AS inflation, OBS_FLAG AS flag
FROM raw
