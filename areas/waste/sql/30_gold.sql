SELECT geo AS country, wst_oper AS treatment,
       TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS waste, OBS_FLAG AS flag
FROM raw
