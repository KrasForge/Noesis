SELECT * FROM gold WHERE NOT regexp_full_match(gene_id, 'HGNC:\d+');
