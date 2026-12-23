"""The notices of the last full month: notice.csv, with the title and value of the whole procedure and its buyers."""

import csv
import datetime
import io
import urllib.request
import zipfile


def fetch(settings, target):
    month = (datetime.date.today().replace(day=1) - datetime.timedelta(days=1)).strftime("%Y-%m")
    with urllib.request.urlopen(settings["address"].format(month=month), timeout=100) as response:
        archive = zipfile.ZipFile(io.BytesIO(response.read()))

    def rows(name):
        return csv.DictReader(io.TextIOWrapper(archive.open(name), encoding="utf-8", newline=""))

    def key(row):
        return row["noticeIdentifier"], row["noticeVersion"]

    purposes = {key(row): row for row in rows("purpose.csv") if not row["lotIdentifier"]}
    buyers = {}
    for row in rows("organisation.csv"):
        if "buyer" in row["organisationRole"].lower() and row["organisationNaturalPerson"] != "true":
            names = buyers.setdefault(key(row), [])
            if row["organisationName"] not in names:
                names.append(row["organisationName"])
    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(["notice_id", "notice_version", "published_on", "notice_kind", "form", "procedure_id", "legal_basis",
                      "title", "nature", "estimated_value", "currency", "buyers"])
        for row in rows("notice.csv"):
            purpose = purposes.get(key(row), {})
            out.writerow([*key(row), row["publicationDate"][:10], row["noticeType"], row["formType"],
                          row["procedureIdentifier"], row["procedureLegalBasis"], purpose.get("title"),
                          purpose.get("mainNature"), purpose.get("estimatedValue"),
                          purpose.get("estimatedValueCurrency"), "; ".join(buyers.get(key(row), []))])
