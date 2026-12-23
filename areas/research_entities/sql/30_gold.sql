SELECT id AS ror_id, "names.types.ror_display" AS name, types AS kinds, status, "locations.geonames_details.country_code" AS country,
       "locations.geonames_details.name" AS city, established, "links.type.website" AS website, "external_ids.type.wikidata.preferred" AS wikidata
FROM raw
