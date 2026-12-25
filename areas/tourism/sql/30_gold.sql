SELECT geo AS country, c_resid AS guests,
       TIME_PERIOD || '-01' AS month, OBS_VALUE AS nights, OBS_FLAG AS flag
FROM raw
