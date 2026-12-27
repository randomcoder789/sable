#!/usr/bin/env python3
"""Build Sable's offline world map (web/world.geo.json) and country table
(sable/rules/countries.json) from Natural Earth 1:110m admin-0 countries.

Source data: Natural Earth (public domain) via nvkelso/natural-earth-vector.
Usage: python tools/build_world.py [path-to-ne_110m_admin_0_countries.geojson]
"""
import json
import os
import sys
import urllib.request

SRC_URL = ("https://raw.githubusercontent.com/nvkelso/natural-earth-vector/"
           "master/geojson/ne_110m_admin_0_countries.geojson")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DISPLAY = {
    "USA": "United States", "RUS": "Russia", "KOR": "South Korea", "PRK": "North Korea",
    "COD": "DR Congo", "COG": "Congo", "TWN": "Taiwan", "VNM": "Vietnam", "IRN": "Iran",
    "SYR": "Syria", "VEN": "Venezuela", "BOL": "Bolivia", "TZA": "Tanzania", "LAO": "Laos",
    "CZE": "Czechia", "TUR": "Türkiye", "GBR": "United Kingdom", "ARE": "United Arab Emirates",
    "DOM": "Dominican Republic", "CAF": "Central African Republic", "SSD": "South Sudan",
    "BIH": "Bosnia and Herzegovina", "MKD": "North Macedonia", "SWZ": "Eswatini",
    "TLS": "Timor-Leste", "CIV": "Côte d'Ivoire", "MMR": "Myanmar", "PSE": "Palestine",
    "GMB": "Gambia", "BHS": "Bahamas", "NLD": "Netherlands", "CHE": "Switzerland",
    "EGY": "Egypt", "YEM": "Yemen",
}

# Small states that are often missing from the 1:110m file but appear in
# threat-intel feeds (ISO 3166-1 alpha-2 -> label position).
EXTRA = {
    "TW": ("Taiwan", 23.7, 121.0),
    "SG": ("Singapore", 1.35, 103.82), "MT": ("Malta", 35.90, 14.51),
    "BH": ("Bahrain", 26.07, 50.55), "CV": ("Cabo Verde", 16.00, -24.01),
    "MU": ("Mauritius", -20.28, 57.58), "KM": ("Comoros", -11.65, 43.33),
    "LI": ("Liechtenstein", 47.17, 9.56), "MC": ("Monaco", 43.75, 7.41),
    "AD": ("Andorra", 42.55, 1.60), "SM": ("San Marino", 43.94, 12.46),
    "MV": ("Maldives", 3.20, 73.22), "SC": ("Seychelles", -4.68, 55.49),
    "ST": ("Sao Tome and Principe", 0.19, 6.61), "MO": ("Macao", 22.20, 113.54),
    "KY": ("Cayman Islands", 19.31, -81.25), "CW": ("Curaçao", 12.17, -68.99),
    "AW": ("Aruba", 12.52, -69.97), "BM": ("Bermuda", 32.32, -64.75),
    "GI": ("Gibraltar", 36.14, -5.35), "IM": ("Isle of Man", 54.24, -4.55),
    "JE": ("Jersey", 49.21, -2.13), "GG": ("Guernsey", 49.47, -2.58),
    "FO": ("Faroe Islands", 61.89, -6.90), "GL": ("Greenland", 71.71, -42.60),
    "LC": ("Saint Lucia", 13.91, -60.98), "VC": ("Saint Vincent and the Grenadines", 13.25, -61.20),
    "GD": ("Grenada", 12.12, -61.68), "AG": ("Antigua and Barbuda", 17.06, -61.80),
    "DM": ("Dominica", 15.41, -61.37), "KN": ("Saint Kitts and Nevis", 17.31, -62.73),
    "TC": ("Turks and Caicos Islands", 21.69, -71.80), "VG": ("British Virgin Islands", 18.42, -64.64),
    "VI": ("U.S. Virgin Islands", 18.34, -64.93), "NR": ("Nauru", -0.52, 166.93),
    "TV": ("Tuvalu", -8.52, 179.20), "PW": ("Palau", 7.51, 134.58),
    "MH": ("Marshall Islands", 7.13, 171.18), "FM": ("Micronesia", 6.92, 158.16),
    "KI": ("Kiribati", 1.87, -157.36), "WS": ("Samoa", -13.76, -172.10),
    "TO": ("Tonga", -21.18, -175.20), "VU": ("Vanuatu", -15.38, 166.96),
}


def round_coords(obj, nd=2):
    if isinstance(obj, float):
        return round(obj, nd)
    if isinstance(obj, list):
        return [round_coords(x, nd) for x in obj]
    return obj


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else None
    if src:
        with open(src, "r", encoding="utf-8") as f:
            data = json.load(f)
    else:
        req = urllib.request.Request(SRC_URL, headers={"User-Agent": "Sable-world-builder/1.0"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.loads(r.read().decode("utf-8"))

    features, countries, seen = [], {}, set()
    for feat in data.get("features", []):
        p = feat.get("properties", {})
        iso2 = p.get("ISO_A2")
        if not iso2 or iso2 == "-99":
            iso2 = p.get("ISO_A2_EH")
        if not iso2 or iso2 == "-99":
            iso2 = p.get("ADM0_A3") or p.get("NAME")
        iso2 = str(iso2).upper()
        a3 = p.get("ADM0_A3")
        name = DISPLAY.get(a3) or DISPLAY.get(iso2) or p.get("NAME") or str(iso2)
        geom = feat.get("geometry") or {}
        geom = {"type": geom.get("type"), "coordinates": round_coords(geom.get("coordinates"))}
        features.append({
            "type": "Feature", "id": iso2,
            "properties": {"name": name, "a3": a3},
            "geometry": geom,
        })
        if iso2 not in seen:
            seen.add(iso2)
            countries[iso2] = {
                "name": name,
                "lat": round(float(p.get("LABEL_Y") or 0), 2),
                "lon": round(float(p.get("LABEL_X") or 0), 2),
            }
    for code, (name, lat, lon) in EXTRA.items():
        if code not in countries:
            countries[code] = {"name": name, "lat": lat, "lon": lon}

    out_geo = os.path.join(ROOT, "web", "world.geo.json")
    out_countries = os.path.join(ROOT, "sable", "rules", "countries.json")
    with open(out_geo, "w", encoding="utf-8") as f:
        json.dump({"type": "FeatureCollection", "features": features}, f, ensure_ascii=False, separators=(",", ":"))
    with open(out_countries, "w", encoding="utf-8") as f:
        json.dump(countries, f, ensure_ascii=False, indent=0, sort_keys=True)
    print("features:", len(features), "countries:", len(countries))
    print("world.geo.json bytes:", os.path.getsize(out_geo))
    print("countries.json bytes:", os.path.getsize(out_countries))
    # quick checks for common codes used by SANS ISC / OTX
    for c in ["US", "RU", "CN", "IR", "KP", "UA", "IL", "GB", "DE", "IN", "BR", "NL", "SG", "TW", "VN", "NG", "PK"]:
        print(c, "->", countries.get(c, {}).get("name"))


if __name__ == "__main__":
    main()
