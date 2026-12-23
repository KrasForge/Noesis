SELECT geo AS country, purchase,
       left(TIME_PERIOD, 4) || '-' || lpad((3 * right(TIME_PERIOD, 1)::INT - 2)::VARCHAR, 2, '0') || '-01' AS quarter, OBS_VALUE AS price_index, OBS_FLAG AS flag
FROM raw
