"""
NVD CVE feed connector — security-specific ingestion that general
news/OSINT connectors don't handle: structured vulnerability data
with CVSS severity scores, not free text to extract entities from.
"""
from __future__ import annotations
import os
import time
import requests
from datetime import datetime, timedelta, timezone


class CVEConnector:
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def validate(self) -> bool:
        return True  # public API, no key required for low-volume use

    def collect(self, since_hours: int = 24) -> list[dict]:
        """CVEs published in the last `since_hours` hours (NVD allows 120 days at most)."""
        now = datetime.now(timezone.utc)
        start = now - timedelta(hours=min(since_hours, 119 * 24))
        key = os.environ.get("NVD_API_KEY")
        results, position = [], 0
        while True:
            resp = requests.get(self.BASE_URL, timeout=30, headers={"apiKey": key} if key else None, params={
                "pubStartDate": start.isoformat(timespec="milliseconds"), "pubEndDate": now.isoformat(timespec="milliseconds"),
                "startIndex": position})
            resp.raise_for_status()
            data = resp.json()
            page = data.get("vulnerabilities", [])
            results += [self._read(item["cve"]) for item in page if item["cve"].get("vulnStatus") != "Rejected"]
            position += len(page)
            if not page or position >= data.get("totalResults", 0):
                return results
            time.sleep(1 if key else 6)     # NVD's limit: 5 questions in 30 seconds without a key

    def _read(self, cve: dict) -> dict:
        severity, score = self._extract_severity(cve.get("metrics", {}))
        return {
            "id": cve["id"],
            "description": next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), ""),
            "severity": severity,
            "score": score,
            "published": cve.get("published"),
            "cwe_ids": self._extract_cwes(cve),
            "affected_products": self._extract_products(cve),
        }

    @staticmethod
    def _extract_cwes(cve: dict) -> list[str]:
        cwes = []
        for weakness in cve.get("weaknesses", []):
            for desc in weakness.get("description", []):
                if desc.get("lang") == "en" and desc.get("value", "").startswith("CWE-"):
                    cwes.append(desc["value"])
        return list(dict.fromkeys(cwes))  # dedupe, keep order

    @staticmethod
    def _extract_products(cve: dict, limit: int = 10) -> list[str]:
        """
        Readable vendor/product names from NVD's own CPE match data —
        this is NVD's reported affected-configuration list, NOT matched
        against any user's actual inventory. "Is this in MY environment"
        still needs an asset inventory Argus doesn't have; this answers
        the separate, real question "what does NVD say is affected."
        """
        products = set()
        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    criteria = match.get("criteria", "")
                    parts = criteria.split(":")
                    if len(parts) > 4:
                        vendor, product = parts[3], parts[4]
                        if vendor != "*" and product != "*":
                            products.add(f"{vendor} {product}".replace("_", " "))
        return sorted(products)[:limit]

    @staticmethod
    def _extract_severity(metrics: dict) -> tuple[str, float | None]:
        """NVD's own rating first, then the one by whoever reported the CVE. (UNKNOWN, None) when nobody rated it yet."""
        for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
            for m in sorted(metrics.get(key) or [], key=lambda m: m.get("type") != "Primary"):
                data = m.get("cvssData", {})
                score = data.get("baseScore")
                if score is not None:
                    # Version 2 keeps the word beside the data, not in it.
                    return (data.get("baseSeverity") or m.get("baseSeverity") or "UNKNOWN").upper(), score
        return "UNKNOWN", None
