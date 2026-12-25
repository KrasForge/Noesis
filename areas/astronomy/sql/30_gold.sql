SELECT pl_name AS planet, hostname AS star, discoverymethod AS method, disc_year AS discovered, disc_facility AS facility,
       pl_orbper AS orbit_days, pl_rade AS radius, pl_bmasse AS mass, pl_eqt AS temperature, st_teff AS star_temperature, sy_dist AS distance
FROM raw
