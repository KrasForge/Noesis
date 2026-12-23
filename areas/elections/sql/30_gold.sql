SELECT strptime(Wahltag, '%d.%m.%Y')::DATE AS held_on, Gebietsart AS area_kind, Gebietsnummer AS area_id, Gebietsname AS area, UegGebietsart AS parent_kind,
       UegGebietsnummer AS parent_id, Gruppenart AS group_kind, Gruppenname AS group_name, coalesce(nullif(Stimme, ''), '-') AS vote, Anzahl AS votes,
       replace(Prozent, ',', '.') AS share, VorpAnzahl AS votes_before, replace(VorpProzent, ',', '.') AS share_before
FROM raw
