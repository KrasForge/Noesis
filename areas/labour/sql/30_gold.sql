SELECT geo AS country, CASE indic_em WHEN 'EMP_LFS' THEN 'employment' WHEN 'ACT' THEN 'activity' END AS indicator,
       sex, TIME_PERIOD || '-01-01' AS year, OBS_VALUE AS rate, OBS_FLAG AS flag
FROM raw
