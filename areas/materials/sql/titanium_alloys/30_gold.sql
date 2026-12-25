SELECT id, eid AS alloy, formula, condition, ph1 AS main_phase, ph2 AS second_phase, ph3 AS third_phase, P1 AS grain_size, P0 AS oxygen,
       YM AS youngs_modulus, YS AS yield_strength, UTS AS tensile_strength, DAR AS elongation, HV AS hardness,
       moe AS molybdenum_equivalent, R2 AS doi
FROM raw
