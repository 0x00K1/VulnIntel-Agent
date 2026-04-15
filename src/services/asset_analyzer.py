"""
Asset analyzer for VulnIntel.

This module performs strict asset-to-CVE relevance matching to reduce false
positives and provides reusable matching results for alerts and task outputs.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple


class AssetAnalyzer:
    """Analyze CVE relevance against user assets using strict matching rules."""

    GENERIC_ASSET_TOKENS: Set[str] = {
        "asset",
        "assets",
        "component",
        "components",
        "generic",
        "service",
        "services",
        "server",
        "servers",
        "system",
        "systems",
        "application",
        "applications",
        "app",
        "apps",
        "device",
        "devices",
        "host",
        "hosts",
        "instance",
        "instances",
        "prod",
        "production",
        "dev",
        "development",
        "test",
        "staging",
        "unknown",
        "none",
        "type",
        "web",
        "db",
    }

    def __init__(self) -> None:
        self.common_software_aliases: Dict[str, List[str]] = {
            "apache": ["apache", "httpd", "apache http server"],
            "nginx": ["nginx", "nginx web server"],
            "mysql": ["mysql", "mysql server", "mariadb"],
            "postgresql": ["postgresql", "postgres", "postgresdb"],
            "windows": ["windows", "microsoft windows", "windows server"],
            "linux": ["linux", "ubuntu", "centos", "debian", "redhat", "rhel"],
            "microsoft": ["microsoft", "msft", "ms office", "office"],
            "oracle": ["oracle", "oracle database", "oracle db"],
            "docker": ["docker", "docker engine", "containerd"],
            "kubernetes": ["kubernetes", "k8s"],
            "openssl": ["openssl", "open ssl"],
        }
        self.alias_to_canonical = self._build_alias_lookup(self.common_software_aliases)

    @staticmethod
    def _normalize_text(text: Any) -> str:
        return re.sub(r"[^a-z0-9]+", " ", str(text or "").lower()).strip()

    @classmethod
    def _tokenize(cls, text: Any) -> Set[str]:
        normalized = cls._normalize_text(text)
        if not normalized:
            return set()
        return {token for token in normalized.split() if token}

    def _build_alias_lookup(self, aliases: Dict[str, List[str]]) -> Dict[str, str]:
        lookup: Dict[str, str] = {}
        for canonical, names in aliases.items():
            canonical_norm = self._normalize_text(canonical)
            if canonical_norm:
                lookup[canonical_norm] = canonical
            for name in names:
                alias_norm = self._normalize_text(name)
                if alias_norm:
                    lookup[alias_norm] = canonical
        return lookup

    def _canonical_products_for_text(self, text: Any) -> Set[str]:
        normalized = self._normalize_text(text)
        if not normalized:
            return set()

        padded = f" {normalized} "
        found: Set[str] = set()
        for alias, canonical in self.alias_to_canonical.items():
            if f" {alias} " in padded:
                found.add(canonical)
        return found

    def _safe_get(self, obj: Any, key: str, default: Any = None) -> Any:
        if isinstance(obj, dict):
            return obj.get(key, default)
        return getattr(obj, key, default)

    def _extract_asset_strings(self, asset: Any) -> Tuple[str, List[str], Set[str], Set[str]]:
        """
        Extract normalized content from one asset entry.

        Returns:
            label, raw_strings, vendor_tokens, product_hint_tokens
        """
        if isinstance(asset, str):
            text = asset.strip()
            return text, ([text] if text else []), set(), set()

        if not isinstance(asset, dict):
            return "", [], set(), set()

        label = (
            str(asset.get("name") or "").strip()
            or str(asset.get("id") or "").strip()
            or str(asset.get("product") or "").strip()
            or str(asset.get("vendor") or "").strip()
        )

        raw_strings: List[str] = []
        for key in ("name", "id", "vendor", "product", "type"):
            value = asset.get(key)
            if isinstance(value, str) and value.strip():
                raw_strings.append(value.strip())

        technologies = asset.get("technologies")
        if isinstance(technologies, list):
            for item in technologies:
                if isinstance(item, str) and item.strip():
                    raw_strings.append(item.strip())
        elif isinstance(technologies, str) and technologies.strip():
            raw_strings.append(technologies.strip())

        vendor_tokens = self._tokenize(asset.get("vendor", ""))
        product_hint_tokens = set()
        for key in ("product", "name", "id"):
            product_hint_tokens.update(self._tokenize(asset.get(key, "")))
        if isinstance(technologies, list):
            for item in technologies:
                product_hint_tokens.update(self._tokenize(item))
        elif isinstance(technologies, str):
            product_hint_tokens.update(self._tokenize(technologies))

        return label, raw_strings, vendor_tokens, product_hint_tokens

    def normalize_user_assets(self, user_assets: List[Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
        """Normalize asset entries while dropping empty/generic-only assets."""
        normalized_assets: List[Dict[str, Any]] = []
        skipped_assets: List[Dict[str, str]] = []

        for index, raw_asset in enumerate(user_assets or []):
            label, raw_strings, vendor_tokens, product_hint_tokens = self._extract_asset_strings(raw_asset)
            joined = " ".join(raw_strings)
            all_tokens = self._tokenize(joined)
            meaningful_tokens = {
                token
                for token in all_tokens
                if len(token) >= 3
                and not token.isdigit()
                and token not in self.GENERIC_ASSET_TOKENS
            }

            canonical_products: Set[str] = set()
            for part in raw_strings:
                canonical_products.update(self._canonical_products_for_text(part))

            product_tokens = {
                token
                for token in (product_hint_tokens or meaningful_tokens)
                if token not in self.GENERIC_ASSET_TOKENS and len(token) >= 3 and not token.isdigit()
            }

            if not meaningful_tokens and not canonical_products and not product_tokens:
                skipped_assets.append(
                    {
                        "index": str(index),
                        "asset": str(raw_asset),
                        "reason": "empty_or_generic_asset",
                    }
                )
                continue

            display_label = label or f"asset_{index}"
            normalized_assets.append(
                {
                    "label": display_label,
                    "raw": raw_asset,
                    "tokens": meaningful_tokens,
                    "canonical_products": canonical_products,
                    "vendor_tokens": {
                        token
                        for token in vendor_tokens
                        if token not in self.GENERIC_ASSET_TOKENS and len(token) >= 3
                    },
                    "product_tokens": product_tokens,
                }
            )

        return normalized_assets, skipped_assets

    def extract_cve_evidence(self, cve: Any) -> Dict[str, Any]:
        """Extract normalized evidence from CVE record/object."""
        description = str(self._safe_get(cve, "description", "") or "")

        affected_products = self._safe_get(cve, "affected_products", []) or []
        if not isinstance(affected_products, list):
            affected_products = []

        product_names = self._safe_get(cve, "product_names", []) or []
        if not isinstance(product_names, list):
            product_names = []

        vendor_names = self._safe_get(cve, "vendor_names", []) or []
        if not isinstance(vendor_names, list):
            vendor_names = []

        evidence_strings: List[str] = []
        evidence_strings.extend([description])
        evidence_strings.extend([str(item) for item in product_names if item is not None])
        evidence_strings.extend([str(item) for item in vendor_names if item is not None])

        product_tokens: Set[str] = set()
        vendor_tokens: Set[str] = set()
        canonical_products: Set[str] = set()

        for product in affected_products:
            if isinstance(product, dict):
                vendor_text = str(product.get("vendor", "") or "")
                product_text = str(
                    product.get("product")
                    or product.get("name")
                    or product.get("component")
                    or ""
                )
                if vendor_text:
                    evidence_strings.append(vendor_text)
                    vendor_tokens.update(self._tokenize(vendor_text))
                if product_text:
                    evidence_strings.append(product_text)
                    product_tokens.update(self._tokenize(product_text))
                    canonical_products.update(self._canonical_products_for_text(product_text))
            elif isinstance(product, str):
                evidence_strings.append(product)
                product_tokens.update(self._tokenize(product))
                canonical_products.update(self._canonical_products_for_text(product))

        for value in product_names:
            product_tokens.update(self._tokenize(value))
            canonical_products.update(self._canonical_products_for_text(value))
        for value in vendor_names:
            vendor_tokens.update(self._tokenize(value))

        canonical_products.update(self._canonical_products_for_text(description))
        description_tokens = {
            token
            for token in self._tokenize(description)
            if len(token) >= 3 and token not in self.GENERIC_ASSET_TOKENS and not token.isdigit()
        }

        return {
            "description": description,
            "description_tokens": description_tokens,
            "product_tokens": {
                token
                for token in product_tokens
                if len(token) >= 3 and token not in self.GENERIC_ASSET_TOKENS and not token.isdigit()
            },
            "vendor_tokens": {
                token
                for token in vendor_tokens
                if len(token) >= 3 and token not in self.GENERIC_ASSET_TOKENS and not token.isdigit()
            },
            "canonical_products": canonical_products,
            "evidence_strings": evidence_strings,
        }

    def match_cve_to_normalized_assets(
        self,
        cve: Any,
        normalized_assets: List[Dict[str, Any]],
        skipped_assets: Optional[List[Dict[str, str]]] = None,
    ) -> Dict[str, Any]:
        """Match CVE evidence against already-normalized assets."""
        evidence = self.extract_cve_evidence(cve)

        matched_assets: List[str] = []
        match_reasons: Dict[str, List[str]] = {}

        for asset in normalized_assets:
            asset_label = asset["label"]
            reasons: List[str] = []

            canonical_overlap = asset["canonical_products"] & evidence["canonical_products"]
            if canonical_overlap:
                reasons.append(
                    "canonical_product_match:" + ",".join(sorted(canonical_overlap))
                )

            vendor_overlap = asset["vendor_tokens"] & evidence["vendor_tokens"]
            product_overlap = asset["product_tokens"] & evidence["product_tokens"]
            if vendor_overlap and product_overlap:
                reasons.append(
                    "vendor_product_match:"
                    + f"vendors={','.join(sorted(vendor_overlap))};"
                    + f"products={','.join(sorted(product_overlap))}"
                )

            if not reasons:
                keyword_overlap = asset["product_tokens"] & evidence["description_tokens"]
                if len(keyword_overlap) >= 2:
                    reasons.append(
                        "description_keyword_match:" + ",".join(sorted(keyword_overlap))
                    )
                elif len(keyword_overlap) == 1:
                    token = next(iter(keyword_overlap))
                    if token in evidence["product_tokens"] or token in self.alias_to_canonical:
                        reasons.append(f"description_keyword_match:{token}")

            if reasons:
                matched_assets.append(asset_label)
                match_reasons[asset_label] = reasons

        return {
            "is_related": bool(matched_assets),
            "matched_assets": matched_assets,
            "match_reasons": match_reasons,
            "skipped_assets": skipped_assets or [],
        }

    def match_cve_to_assets(self, cve: Any, user_assets: List[Any]) -> Dict[str, Any]:
        """
        Primary matching API.

        Returns:
            {
              "is_related": bool,
              "matched_assets": [..],
              "match_reasons": {...},
              "skipped_assets": [..]
            }
        """
        normalized_assets, skipped_assets = self.normalize_user_assets(user_assets or [])
        if not normalized_assets:
            return {
                "is_related": False,
                "matched_assets": [],
                "match_reasons": {},
            "skipped_assets": skipped_assets,
        }
        return self.match_cve_to_normalized_assets(cve, normalized_assets, skipped_assets)
