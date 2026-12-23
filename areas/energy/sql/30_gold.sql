SELECT geo AS country, nrg_bal AS use,
       TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS share, OBS_FLAG AS flag
FROM raw
