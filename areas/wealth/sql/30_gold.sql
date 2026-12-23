SELECT KEY AS series, left(TIME_PERIOD, 4) || '-' || lpad((3 * right(TIME_PERIOD, 1)::INT - 2)::VARCHAR, 2, '0') || '-01' AS quarter, REF_AREA AS country,
       INSTR_ASSET AS instrument, DWA_GRP AS household_group, UNIT_MEASURE AS unit, OBS_VALUE AS value
FROM raw
