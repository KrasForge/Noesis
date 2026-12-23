SELECT trim("#JCAT") AS jcat, nullif(trim(Satcat), '-') AS norad, nullif(trim(Launch_Tag), '-') AS launch, trim(Piece) AS cospar, trim(Type) AS type,
       trim(Name) AS name, trim(LDate) AS launched, trim(Status) AS status, trim(DDate) AS status_since, trim(Owner) AS owner, trim(State) AS state,
       nullif(trim(Mass), '-') AS mass, nullif(trim(Perigee), '-') AS perigee, nullif(nullif(trim(Apogee), '-'), 'Inf') AS apogee, nullif(trim(Inc), '-') AS inclination, trim(OpOrbit) AS orbit
FROM raw
