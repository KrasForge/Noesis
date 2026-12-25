SELECT rep_mar AS port, direct AS direction,
       TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS weight, OBS_FLAG AS flag
FROM raw
