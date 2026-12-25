SELECT feature.properties.planid AS plan_id, feature.properties.planname AS name, feature.properties.bezirk AS district,
       feature.properties.planartname AS kind, feature.properties.bereich AS area, feature.properties.inhalt AS content,
       feature.properties.bp_rechtsstand AS status, feature.properties.afs_beschl AS decided_on,
       feature.properties.festsg_am AS adopted_on, feature.properties.scan_www AS document,
       CASE WHEN numberReturned = numberMatched THEN CAST(to_json(feature.geometry) AS VARCHAR)
            ELSE error('the server returned only a part of the shapes') END AS geometry
FROM (SELECT unnest(features) AS feature, numberReturned, numberMatched FROM raw)
