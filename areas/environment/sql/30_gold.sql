SELECT uuid AS station_id, number, longname AS name, water.longname AS water, km AS river_km, agency, longitude, latitude
FROM raw
