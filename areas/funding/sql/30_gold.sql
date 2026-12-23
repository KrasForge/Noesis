SELECT id AS project_id, acronym, title, status, nullif(ecSignatureDate, '') AS signed_on, startDate AS starts_on, endDate AS ends_on, replace(totalCost, ',', '.') AS cost,
       replace(ecMaxContribution, ',', '.') AS eu_contribution, fundingScheme AS scheme, topics AS topic, legalBasis AS legal_basis, grantDoi AS doi
FROM raw
