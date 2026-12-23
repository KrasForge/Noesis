"""One row for each review in the feed, which is one JSON document of 200 MB."""

import csv
import json
import urllib.request


def one(value):
    return (value[0] if value else {}) if isinstance(value, list) else (value or {})


def fetch(settings, target):
    with urllib.request.urlopen(settings["address"], timeout=100) as response:
        elements = json.load(response)["dataFeedElement"]
    with open(target, "w", encoding="utf-8", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(["entry", "url", "claim", "claimed_by", "claimed_on", "publisher", "published_on", "verdict"])
        entry = 0
        for element in elements:
            items = element.get("item") or []
            for review in items if isinstance(items, list) else [items]:
                entry += 1
                claim = one(review.get("itemReviewed"))
                rating = one(review.get("reviewRating"))
                out.writerow([entry, review.get("url"), review.get("claimReviewed"), one(claim.get("author")).get("name"),
                              claim.get("datePublished"), one(review.get("author")).get("name"),
                              review.get("datePublished"), rating.get("alternateName")])
