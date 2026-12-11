from __future__ import annotations

from typing import Any

JURISDICTION_RISK_VERSION = "jurisdiction-risk-v2026.10"
JURISDICTION_PUBLICATION_DATE = "2026-10-30"
JURISDICTION_EFFECTIVE_DATE = "2026-10-30"
JURISDICTION_SOURCE = (
    "FATF Plenary Statements (30 October 2026) + Separate Sanctions & Internal Offshore Corridor Policy"
)
FATF_BLACK_LIST_SOURCE_URL = (
    "https://www.fatf-gafi.org/en/publications/High-risk-and-other-monitored-jurisdictions/"
    "Call-for-action-october-2026.html"
)
FATF_GREY_LIST_SOURCE_URL = (
    "https://www.fatf-gafi.org/en/publications/High-risk-and-other-monitored-jurisdictions/"
    "Increased-monitoring-october-2026.html"
)

DOMESTIC_CODES = {"IN", "INDIA", "IND", "DOMESTIC"}

# 1. FATF High-Risk Jurisdictions Subject to a Call for Action ("Black List") - 30 Oct 2026
FATF_CALL_FOR_ACTION_ISO: dict[str, str] = {
    "IR": "Iran",
    "KP": "Democratic People's Republic of Korea",
    "MM": "Myanmar",
}
FATF_BLACK_LIST = {
    "IR", "IRAN",
    "KP", "NORTH KOREA", "DPRK",
    "MM", "MYANMAR",
}

# 2. FATF Jurisdictions Under Increased Monitoring ("Grey List") - 30 Oct 2026 (18 jurisdictions)
FATF_INCREASED_MONITORING_ISO: dict[str, str] = {
    "AO": "Angola",
    "BO": "Bolivia",
    "BA": "Bosnia and Herzegovina",
    "CM": "Cameroon",
    "HT": "Haiti",
    "IQ": "Iraq",
    "KE": "Kenya",
    "KW": "Kuwait",
    "LA": "Lao PDR",
    "LB": "Lebanon",
    "NP": "Nepal",
    "PG": "Papua New Guinea",
    "SS": "South Sudan",
    "SY": "Syria",
    "VE": "Venezuela",
    "VN": "Vietnam",
    "VG": "Virgin Islands (UK)",
    "YE": "Yemen",
}
FATF_GREY_LIST = {
    "AO", "ANGOLA",
    "BO", "BOLIVIA",
    "BA", "BOSNIA AND HERZEGOVINA", "BOSNIA",
    "CM", "CAMEROON",
    "HT", "HAITI",
    "IQ", "IRAQ",
    "KE", "KENYA",
    "KW", "KUWAIT",
    "LA", "LAO PDR", "LAOS",
    "LB", "LEBANON",
    "NP", "NEPAL",
    "PG", "PAPUA NEW GUINEA",
    "SS", "SOUTH SUDAN",
    "SY", "SYRIA",
    "VE", "VENEZUELA",
    "VN", "VIETNAM",
    "VG", "BVI", "BRITISH VIRGIN ISLANDS", "VIRGIN ISLANDS (UK)",
    "YE", "YEMEN",
}

# 3. Separate Sanctions-Referenced Jurisdictions (UNSC / UAPA / Internal Sanctions Policy)
SANCTIONS_JURISDICTIONS_ISO: dict[str, str] = {
    "KP": "Democratic People's Republic of Korea",
    "IR": "Iran",
    "SY": "Syria",
    "RU": "Russia",
    "BY": "Belarus",
    "CU": "Cuba",
}
SANCTIONS_JURISDICTIONS = {
    "KP", "NORTH KOREA", "DPRK",
    "IR", "IRAN",
    "SY", "SYRIA",
    "RU", "RUSSIA",
    "BY", "BELARUS",
    "CU", "CUBA",
}

# 4. Internal Offshore / Secrecy / Transit Corridors (NOT FATF Call for Action)
INTERNAL_OFFSHORE_CORRIDORS_ISO: dict[str, str] = {
    "AE": "United Arab Emirates",
    "KY": "Cayman Islands",
    "PA": "Panama",
    "BS": "Bahamas",
    "SC": "Seychelles",
    "MU": "Mauritius",
    "VU": "Vanuatu",
}
OFFSHORE_SECRECY_CORRIDORS = {
    "AE", "UAE", "UNITED ARAB EMIRATES",
    "KY", "CAYMAN", "CAYMAN ISLANDS",
    "PA", "PANAMA",
    "BS", "BAHAMAS",
    "SC", "SEYCHELLES",
    "MU", "MAURITIUS",
    "VU", "VANUATU",
}

# Strictly FATF Call for Action only — offshore corridors are NEVER merged into FATF Blacklist
HIGH_RISK_JURISDICTIONS = FATF_BLACK_LIST

MEDIUM_RISK_JURISDICTIONS = FATF_GREY_LIST | {
    "CYPRUS", "CY",
    "MALTA", "MT",
    "HONG KONG", "HK",
    "TURKEY", "TR",
    "THAILAND", "TH",
}

LOW_RISK_JURISDICTIONS = {
    "US", "USA", "UNITED STATES",
    "GB", "UK", "UNITED KINGDOM",
    "SG", "SINGAPORE",
    "DE", "GERMANY",
    "FR", "FRANCE",
    "JP", "JAPAN",
    "AU", "AUSTRALIA",
    "CA", "CANADA",
    "CH", "SWITZERLAND",
    "NL", "NETHERLANDS",
}

_CANONICAL_ISO_MAP: dict[str, str] = {
    "INDIA": "IN", "IND": "IN", "DOMESTIC": "IN", "IN": "IN",
    "UNITED ARAB EMIRATES": "AE", "DUBAI": "AE", "ABU DHABI": "AE", "UAE": "AE", "AE": "AE",
    "UNITED STATES": "US", "USA": "US", "US": "US",
    "UNITED KINGDOM": "GB", "UK": "GB", "GB": "GB",
    "SINGAPORE": "SG", "SG": "SG",
    "GERMANY": "DE", "DE": "DE",
    "CAYMAN ISLANDS": "KY", "CAYMAN": "KY", "KY": "KY",
    "DPRK": "KP", "NORTH KOREA": "KP", "KP": "KP",
    "IRAN": "IR", "IR": "IR",
    "MYANMAR": "MM", "MM": "MM",
    "ANGOLA": "AO", "AO": "AO",
    "BOLIVIA": "BO", "BO": "BO",
    "BOSNIA AND HERZEGOVINA": "BA", "BOSNIA": "BA", "BA": "BA",
    "CAMEROON": "CM", "CM": "CM",
    "HAITI": "HT", "HT": "HT",
    "IRAQ": "IQ", "IQ": "IQ",
    "KENYA": "KE", "KE": "KE",
    "KUWAIT": "KW", "KW": "KW",
    "LAO PDR": "LA", "LAOS": "LA", "LA": "LA",
    "LEBANON": "LB", "LB": "LB",
    "NEPAL": "NP", "NP": "NP",
    "PAPUA NEW GUINEA": "PG", "PG": "PG",
    "SOUTH SUDAN": "SS", "SS": "SS",
    "SYRIA": "SY", "SY": "SY",
    "VENEZUELA": "VE", "VE": "VE",
    "VIETNAM": "VN", "VN": "VN",
    "BVI": "VG", "BRITISH VIRGIN ISLANDS": "VG", "VIRGIN ISLANDS (UK)": "VG", "VG": "VG",
    "YEMEN": "YE", "YE": "YE",
    "PANAMA": "PA", "PA": "PA",
    "BAHAMAS": "BS", "BS": "BS",
    "SEYCHELLES": "SC", "SC": "SC",
    "MAURITIUS": "MU", "MU": "MU",
    "VANUATU": "VU", "VU": "VU",
    "RUSSIA": "RU", "RU": "RU",
    "BELARUS": "BY", "BY": "BY",
    "CUBA": "CU", "CU": "CU",
}


def normalize_country_code(country: Any) -> str:
    raw = str(country or "").strip().upper()
    if not raw:
        return ""
    return _CANONICAL_ISO_MAP.get(raw, raw)


def classify_jurisdiction_tier(country: Any) -> str:
    code = normalize_country_code(country)
    if not code or code in ("UNSPECIFIED", "UNKNOWN", "N/A"):
        return "UNKNOWN"
    if code in DOMESTIC_CODES:
        return "DOMESTIC"
    if code in FATF_CALL_FOR_ACTION_ISO:
        return "FATF_CALL_FOR_ACTION"
    if code in FATF_INCREASED_MONITORING_ISO:
        return "FATF_INCREASED_MONITORING"
    if code in INTERNAL_OFFSHORE_CORRIDORS_ISO:
        return "INTERNAL_OFFSHORE_CORRIDOR"
    if code in SANCTIONS_JURISDICTIONS_ISO:
        return "SANCTIONS_LISTED"
    if code in MEDIUM_RISK_JURISDICTIONS:
        return "MEDIUM_RISK_MONITORED"
    if code in LOW_RISK_JURISDICTIONS:
        return "LOW_RISK_PARTNER"
    return "STANDARD"


def classify_jurisdiction_risk(country: Any) -> str:
    tier = classify_jurisdiction_tier(country)
    if tier in ("FATF_CALL_FOR_ACTION", "SANCTIONS_LISTED"):
        return "HIGH"
    if tier in ("FATF_INCREASED_MONITORING", "INTERNAL_OFFSHORE_CORRIDOR", "MEDIUM_RISK_MONITORED"):
        return "MEDIUM"
    if tier == "LOW_RISK_PARTNER":
        return "LOW"
    return tier


def is_foreign_country(country: Any) -> bool:
    code = normalize_country_code(country)
    return bool(code) and code not in DOMESTIC_CODES and code not in ("UNSPECIFIED", "UNKNOWN", "N/A")


def get_jurisdiction_record(country: Any) -> dict[str, Any]:
    code = normalize_country_code(country)
    tier = classify_jurisdiction_tier(code)
    if code in FATF_CALL_FOR_ACTION_ISO:
        return {
            "iso_code": code,
            "canonical_name": FATF_CALL_FOR_ACTION_ISO[code],
            "category": "FATF_CALL_FOR_ACTION",
            "source_url": FATF_BLACK_LIST_SOURCE_URL,
            "publication_date": JURISDICTION_PUBLICATION_DATE,
            "effective_date": JURISDICTION_EFFECTIVE_DATE,
        }
    if code in FATF_INCREASED_MONITORING_ISO:
        return {
            "iso_code": code,
            "canonical_name": FATF_INCREASED_MONITORING_ISO[code],
            "category": "FATF_INCREASED_MONITORING",
            "source_url": FATF_GREY_LIST_SOURCE_URL,
            "publication_date": JURISDICTION_PUBLICATION_DATE,
            "effective_date": JURISDICTION_EFFECTIVE_DATE,
        }
    if code in INTERNAL_OFFSHORE_CORRIDORS_ISO:
        return {
            "iso_code": code,
            "canonical_name": INTERNAL_OFFSHORE_CORRIDORS_ISO[code],
            "category": "INTERNAL_OFFSHORE_CORRIDOR",
            "source_url": "INTERNAL_CORRIDOR_POLICY",
            "publication_date": JURISDICTION_PUBLICATION_DATE,
            "effective_date": JURISDICTION_EFFECTIVE_DATE,
        }
    return {
        "iso_code": code or "UNKNOWN",
        "canonical_name": code or "Unknown",
        "category": tier,
        "source_url": None,
        "publication_date": JURISDICTION_PUBLICATION_DATE,
        "effective_date": JURISDICTION_EFFECTIVE_DATE,
    }


def get_jurisdiction_risk_metadata() -> dict[str, Any]:
    return {
        "version": JURISDICTION_RISK_VERSION,
        "publication_date": JURISDICTION_PUBLICATION_DATE,
        "effective_date": JURISDICTION_EFFECTIVE_DATE,
        "source": JURISDICTION_SOURCE,
        "fatf_call_for_action": [
            {
                "iso_code": code,
                "canonical_name": name,
                "source_url": FATF_BLACK_LIST_SOURCE_URL,
                "publication_date": JURISDICTION_PUBLICATION_DATE,
                "effective_date": JURISDICTION_EFFECTIVE_DATE,
            }
            for code, name in sorted(FATF_CALL_FOR_ACTION_ISO.items())
        ],
        "fatf_increased_monitoring": [
            {
                "iso_code": code,
                "canonical_name": name,
                "source_url": FATF_GREY_LIST_SOURCE_URL,
                "publication_date": JURISDICTION_PUBLICATION_DATE,
                "effective_date": JURISDICTION_EFFECTIVE_DATE,
            }
            for code, name in sorted(FATF_INCREASED_MONITORING_ISO.items())
        ],
        "sanctions_jurisdictions": [
            {"iso_code": code, "canonical_name": name}
            for code, name in sorted(SANCTIONS_JURISDICTIONS_ISO.items())
        ],
        "internal_offshore_corridors": [
            {"iso_code": code, "canonical_name": name}
            for code, name in sorted(INTERNAL_OFFSHORE_CORRIDORS_ISO.items())
        ],
        "fatf_black_list": sorted(FATF_CALL_FOR_ACTION_ISO.keys()),
        "fatf_grey_list": sorted(FATF_INCREASED_MONITORING_ISO.keys()),
        "offshore_corridors": sorted(INTERNAL_OFFSHORE_CORRIDORS_ISO.keys()),
        "low_risk_partners": sorted(LOW_RISK_JURISDICTIONS),
    }
