SELECT geo AS country, coop_ptn AS counted_by,
       TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS applications, OBS_FLAG AS flag
FROM raw
