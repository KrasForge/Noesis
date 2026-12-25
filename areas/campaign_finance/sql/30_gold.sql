SELECT "ECRef" AS reference, "RegulatedEntityName" AS recipient, "RegulatedEntityType" AS recipient_kind, replace(ltrim("Value", '£'), ',', '') AS amount,
       strptime(nullif("AcceptedDate", ''), '%d/%m/%Y')::DATE AS accepted_on, strptime(nullif("ReceivedDate", ''), '%d/%m/%Y')::DATE AS received_on,
       strptime(nullif("ReportedDate", ''), '%d/%m/%Y')::DATE AS reported_on, trim("DonorName") AS donor, "DonorStatus" AS donor_kind,
       "DonationType" AS donation_kind, "NatureOfDonation" AS nature, "RegisterName" AS register, "ReportingPeriodName" AS period
FROM raw
