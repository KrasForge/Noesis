SELECT hgnc_id AS gene_id, symbol, name, locus_group AS gene_group, locus_type AS kind, location, prev_symbol AS earlier_symbols,
       ensembl_gene_id AS ensembl_id, uniprot_ids, omim_id, date_approved_reserved AS approved_on, date_modified AS modified_on
FROM raw
