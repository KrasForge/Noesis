SELECT geo AS country, fishreg AS area, TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS catch, OBS_FLAG AS flag
FROM raw
