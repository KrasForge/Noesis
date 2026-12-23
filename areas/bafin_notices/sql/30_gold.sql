SELECT row_number() OVER () AS entry, "BAFIN-ID" AS bafin_id, "NAME" AS name, "LEI" AS lei, "ORT" AS city, "LAND" AS country, "GATTUNG" AS kind,
       "ERLAUBNISSE/ZULASSUNG/TÄTIGKEITEN" AS permission, regexp_replace(nullif("ERTEILUNGSDATUM", ''), '^(\d\d)\.(\d\d)\.(\d{4})$', '\3-\2-\1') AS granted_on,
       regexp_replace(nullif("ENDE AM", ''), '^(\d\d)\.(\d\d)\.(\d{4})$', '\3-\2-\1') AS ended_on, "ENDEGRUND" AS ended_why
FROM raw
