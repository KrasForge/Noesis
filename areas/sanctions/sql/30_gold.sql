SELECT row_number() OVER () AS entry, "Unique ID" AS sanction_id, trim(concat_ws(' ', nullif("Name 1", ''), nullif("Name 2", ''), nullif("Name 3", ''),
           nullif("Name 4", ''), nullif("Name 5", ''), nullif("Name 6", ''))) AS name, "Name type" AS name_kind, "Designation Type" AS kind, "Regime Name" AS regime,
       "Sanctions Imposed" AS measures, strptime(nullif("Date Designated", ''), '%d/%m/%Y')::DATE AS designated_on,
       strptime(nullif("Last Updated", ''), '%d/%m/%Y')::DATE AS updated_on, "Address Country" AS country, "Nationality(/ies)" AS nationality,
       "UN Reference Number" AS un_reference, "IMO number" AS imo_number
FROM raw
