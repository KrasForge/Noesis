SELECT feature.properties.brwid AS zone_id, feature.properties.bezirk AS district, feature.properties.nutzung AS use,
       feature.properties.brw AS land_value, feature.properties.gfz AS floor_area_ratio,
       feature.properties.beitragszustand AS contributions, feature.properties.stichtag AS valued_on,
       CASE WHEN numberReturned = numberMatched THEN CAST(to_json(feature.geometry) AS VARCHAR)
            ELSE error('the server returned only a part of the shapes') END AS geometry
FROM (SELECT unnest(features) AS feature, numberReturned, numberMatched FROM raw)
