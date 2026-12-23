SELECT geo AS country, sectperf AS sector,
       TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS spending, OBS_FLAG AS flag
FROM raw
