SELECT "Model" AS model, "Organization" AS organization, "Publication date" AS published_on,
       row_number() OVER (PARTITION BY "Model" ORDER BY "Publication date", "Organization", "Link", "Last modified") AS entry,
       "Country (of organization)" AS country, "Domain" AS domain, "Parameters" AS parameters,
       "Training compute (FLOP)" AS training_compute, "Confidence" AS confidence, "Model accessibility" AS accessibility, "Link" AS link
FROM raw
