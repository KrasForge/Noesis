SELECT DONOR AS donor, MEASURE AS measure, FLOW_TYPE AS flow, PRICE_BASE AS price_base, TIME_PERIOD || '-01-01' AS year,
       OBS_VALUE AS amount, BASE_PER AS base_year, OBS_STATUS AS status
FROM raw
