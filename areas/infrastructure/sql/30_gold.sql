SELECT gppd_idnr AS plant_id, name, country, capacity_mw AS capacity, primary_fuel AS fuel, commissioning_year AS commissioned, owner, latitude,
       longitude, source
FROM raw
