SELECT * FROM gold WHERE spacegroup_number NOT BETWEEN 1 AND 230;
SELECT * FROM gold WHERE density < 0;
SELECT * FROM gold WHERE band_gap < 0 OR band_gap_mbj < 0;
