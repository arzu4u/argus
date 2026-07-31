"""
NVD CVE feed connector — security-specific ingestion that general
news/OSINT connectors don't handle: structured vulnerability data
with CVSS severity scores, not free text to extract entities from.
"""
from __future__ import annotations
import requests
from datetime import datetime, timedelta, timezone


class CVEConnector:
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def validate(self) -> bool:
        return True  # public API, no key required for low-volume use

    def collect(self, since_hours: int = 24) -> list[dict]:
        """Fetch CVEs published in the last `since_hours` hours."""
        start = (datetime.now(timezone.utc) - timedelta(hours=since_hours)).isoformat()
        params = {"pubStartDate": start, "pubEndDate": datetime.now(timezone.utc).isoformat()}
        resp = requests.get(self.BASE_URL, params=params, timeout=30)
        resp.raise_for_status()
        data = resp.json()

        results = []
        for item in data.get("vulnerabilities", []):
            cve = item["cve"]
            metrics = cve.get("metrics", {})
            severity, score = self._extract_severity(metrics)
            results.append({
                "id": cve["id"],
                "description": next(
                    (d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), ""
                ),
                "severity": severity,
                "score": score,
                "published": cve.get("published"),
                "cwe_ids": self._extract_cwes(cve),
                "affected_products": self._extract_products(cve),
            })
        return results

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
    def _extract_severity(metrics: dict) -> tuple[str, float]:
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                m = metrics[key][0]["cvssData"]
                return m.get("baseSeverity", "UNKNOWN"), m.get("baseScore", 0.0)
        return "UNKNOWN", 0.0
