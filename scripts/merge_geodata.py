#!/usr/bin/env python3
"""Merge local custom rules into Loyalsoldier V2Ray geosite.dat and geoip.dat."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

CUSTOM_GEOSITE_DIRECT = "RAYD-DIRECT"
CUSTOM_GEOSITE_PROXY = "RAYD-PROXY"
CUSTOM_GEOIP_APPLE = "RAYD-APPLE"

REQUIRED_GEOSITE = {
    "115",
    "APPLE",
    "CATEGORY-AI-!CN",
    "NOTION",
    "MICROSOFT",
    "AMAZON",
    "YOUTUBE",
    "REDDIT",
    "GOOGLE",
    "GOOGLE-PLAY",
    "GITHUB",
    "TELEGRAM",
    "STEAM",
    "ZOHO",
    "LINKEDIN",
    "WHATSAPP",
    "FACEBOOK",
    "NODESEEK",
    "HUAWEI",
    "TENCENT",
    "ALIYUN",
    "CN",
    "GEOLOCATION-!CN",
    CUSTOM_GEOSITE_DIRECT,
    CUSTOM_GEOSITE_PROXY,
}
REQUIRED_GEOIP = {
    "CN",
    "PRIVATE",
    "GOOGLE",
    "TELEGRAM",
    "FACEBOOK",
    CUSTOM_GEOIP_APPLE,
}


def encode_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative varint")
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated varint")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


def field_varint(number: int, value: int) -> bytes:
    return encode_varint((number << 3) | 0) + encode_varint(value)


def field_bytes(number: int, payload: bytes) -> bytes:
    return encode_varint((number << 3) | 2) + encode_varint(len(payload)) + payload


def iter_fields(data: bytes):
    offset = 0
    while offset < len(data):
        key, offset = read_varint(data, offset)
        number = key >> 3
        wire_type = key & 7
        if number == 0:
            raise ValueError("invalid protobuf field number 0")
        if wire_type == 0:
            value, offset = read_varint(data, offset)
        elif wire_type == 1:
            if offset + 8 > len(data):
                raise ValueError("truncated fixed64 field")
            value = data[offset:offset + 8]
            offset += 8
        elif wire_type == 2:
            length, offset = read_varint(data, offset)
            if offset + length > len(data):
                raise ValueError("truncated length-delimited field")
            value = data[offset:offset + length]
            offset += length
        elif wire_type == 5:
            if offset + 4 > len(data):
                raise ValueError("truncated fixed32 field")
            value = data[offset:offset + 4]
            offset += 4
        else:
            raise ValueError(f"unsupported wire type {wire_type}")
        yield number, wire_type, value


def parse_dat_entries(data: bytes) -> list[tuple[str, bytes]]:
    entries: list[tuple[str, bytes]] = []
    for number, wire_type, value in iter_fields(data):
        if number != 1 or wire_type != 2:
            raise ValueError(f"unexpected top-level field {number}/{wire_type}")
        name = None
        for inner_number, inner_wire_type, inner_value in iter_fields(value):
            if inner_number == 1 and inner_wire_type == 2:
                name = inner_value.decode("utf-8")
                break
        if not name:
            raise ValueError("entry missing category name")
        entries.append((name, value))
    if not entries:
        raise ValueError("dat file contains no entries")
    return entries


def parse_domain_list(path: Path) -> list[tuple[int, str]]:
    rules: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 2:
            raise ValueError(f"{path}:{line_number}: expected RULE-TYPE,value")
        rule_type = parts[0].upper()
        value = parts[1]
        if rule_type == "DOMAIN-SUFFIX":
            domain_type = 2
            value = value.lstrip(".").lower()
        elif rule_type == "DOMAIN":
            domain_type = 3
            value = value.lower()
        elif rule_type == "DOMAIN-KEYWORD":
            domain_type = 0
            value = value.lower()
        elif rule_type == "DOMAIN-REGEX":
            domain_type = 1
        else:
            raise ValueError(f"{path}:{line_number}: unsupported rule type {rule_type}")
        if not value:
            raise ValueError(f"{path}:{line_number}: empty domain")
        key = (domain_type, value)
        if key not in seen:
            seen.add(key)
            rules.append(key)
    if not rules:
        raise ValueError(f"{path}: no rules found")
    return rules


def parse_cidr_list(path: Path):
    networks = {}
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            network = ipaddress.ip_network(line, strict=True)
        except ValueError as exc:
            raise ValueError(f"{path}:{line_number}: invalid CIDR {line}: {exc}") from exc
        key = (network.version, int(network.network_address), network.prefixlen)
        networks[key] = network
    if not networks:
        raise ValueError(f"{path}: no CIDRs found")
    return [networks[key] for key in sorted(networks)]


def encode_geosite_entry(name: str, rules: list[tuple[int, str]]) -> bytes:
    entry = field_bytes(1, name.encode("utf-8"))
    for domain_type, value in sorted(rules):
        domain = field_varint(1, domain_type) + field_bytes(2, value.encode("utf-8"))
        entry += field_bytes(2, domain)
    return entry


def encode_geoip_entry(name: str, networks) -> bytes:
    entry = field_bytes(1, name.encode("utf-8"))
    for network in networks:
        cidr = field_bytes(1, network.network_address.packed) + field_varint(2, network.prefixlen)
        entry += field_bytes(2, cidr)
    return entry


def merge_dat(upstream: bytes, custom: list[tuple[str, bytes]]) -> bytes:
    custom_names = {name.upper() for name, _ in custom}
    output = bytearray()
    for name, raw in parse_dat_entries(upstream):
        if name.upper() in custom_names:
            continue
        output += field_bytes(1, raw)
    for _, raw in custom:
        output += field_bytes(1, raw)
    return bytes(output)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_asset(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    path.with_name(path.name + ".sha256sum").write_text(f"{sha256(data)}  {path.name}\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream-geosite", required=True, type=Path)
    parser.add_argument("--upstream-geoip", required=True, type=Path)
    parser.add_argument("--direct-list", default=Path("my-direct.list"), type=Path)
    parser.add_argument("--proxy-list", default=Path("my-proxy.list"), type=Path)
    parser.add_argument("--apple-cidr", default=Path("custom/geoip/apple.cidrs.txt"), type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--upstream-label", default="latest")
    args = parser.parse_args()

    upstream_geosite = args.upstream_geosite.read_bytes()
    upstream_geoip = args.upstream_geoip.read_bytes()
    direct_rules = parse_domain_list(args.direct_list)
    proxy_rules = parse_domain_list(args.proxy_list)
    apple_networks = parse_cidr_list(args.apple_cidr)

    custom_geosite = [
        (CUSTOM_GEOSITE_DIRECT, encode_geosite_entry(CUSTOM_GEOSITE_DIRECT, direct_rules)),
        (CUSTOM_GEOSITE_PROXY, encode_geosite_entry(CUSTOM_GEOSITE_PROXY, proxy_rules)),
    ]
    custom_geoip = [
        (CUSTOM_GEOIP_APPLE, encode_geoip_entry(CUSTOM_GEOIP_APPLE, apple_networks)),
    ]
    merged_geosite = merge_dat(upstream_geosite, custom_geosite)
    merged_geoip = merge_dat(upstream_geoip, custom_geoip)

    geosite_entries = parse_dat_entries(merged_geosite)
    geoip_entries = parse_dat_entries(merged_geoip)
    geosite_names = {name.upper() for name, _ in geosite_entries}
    geoip_names = {name.upper() for name, _ in geoip_entries}
    missing_geosite = sorted(REQUIRED_GEOSITE - geosite_names)
    missing_geoip = sorted(REQUIRED_GEOIP - geoip_names)
    if missing_geosite or missing_geoip:
        raise ValueError(f"required categories missing: geosite={missing_geosite} geoip={missing_geoip}")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_asset(args.output_dir / "geosite.dat", merged_geosite)
    write_asset(args.output_dir / "geoip.dat", merged_geoip)
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "upstream": {
            "repository": "Loyalsoldier/v2ray-rules-dat",
            "release": args.upstream_label,
            "geosite_sha256": sha256(upstream_geosite),
            "geoip_sha256": sha256(upstream_geoip),
        },
        "outputs": {
            "geosite.dat": {
                "bytes": len(merged_geosite),
                "sha256": sha256(merged_geosite),
                "categories": len(geosite_entries),
                "custom_categories": {
                    CUSTOM_GEOSITE_DIRECT: len(direct_rules),
                    CUSTOM_GEOSITE_PROXY: len(proxy_rules),
                },
            },
            "geoip.dat": {
                "bytes": len(merged_geoip),
                "sha256": sha256(merged_geoip),
                "categories": len(geoip_entries),
                "custom_categories": {CUSTOM_GEOIP_APPLE: len(apple_networks)},
            },
        },
    }
    (args.output_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"geosite.dat: {len(geosite_entries)} categories, custom {CUSTOM_GEOSITE_DIRECT}={len(direct_rules)}, {CUSTOM_GEOSITE_PROXY}={len(proxy_rules)}")
    print(f"geoip.dat: {len(geoip_entries)} categories, custom {CUSTOM_GEOIP_APPLE}={len(apple_networks)}")
    print(f"wrote {args.output_dir}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
