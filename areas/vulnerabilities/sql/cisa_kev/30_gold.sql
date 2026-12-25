SELECT cveID AS cve, vendorProject AS vendor, product, vulnerabilityName AS name, dateAdded AS added_on,
       dueDate AS due_on, knownRansomwareCampaignUse AS ransomware, cwes AS weaknesses, shortDescription AS description
FROM raw
