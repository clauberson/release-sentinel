"""Normalize documented SPDX and CycloneDX JSON inventories for deterministic diffing."""
import json
from pathlib import Path

SUPPORTED_SPDX = {"SPDX-2.2", "SPDX-2.3"}
SUPPORTED_CYCLONEDX = {"1.4", "1.5", "1.6"}


class UnsupportedSBOM(ValueError):
    """The document is malformed, ambiguous or uses an unsupported schema."""


def _text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise UnsupportedSBOM(f"{field} must be a non-empty string")
    return value.strip()


def _purl_parts(purl):
    """Split a PURL into a version-independent identity and its optional version."""
    head = purl.split("?", 1)[0].split("#", 1)[0]
    if "@" in head:
        base, version = head.rsplit("@", 1)
        return base, version
    return head, ""


def _identity(purl, group, name):
    if purl:
        return _purl_parts(purl.strip())[0]
    return "/".join(part for part in (group, name) if part).casefold()


def _index(items):
    components = {}
    for identity, version in items:
        if identity in components and components[identity] != version:
            raise UnsupportedSBOM(f"ambiguous duplicate component: {identity}")
        components[identity] = version
    return components


def _version(value, field):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise UnsupportedSBOM(f"{field} must be a string")
    return value.strip()


def _purl(value, field):
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise UnsupportedSBOM(f"{field} must be a non-empty string")
    return value.strip()


def _spdx_components(packages):
    if not isinstance(packages, list):
        raise UnsupportedSBOM("SPDX packages must be an array")
    items = []
    for package in packages:
        if not isinstance(package, dict):
            raise UnsupportedSBOM("SPDX package must be an object")
        name = _text(package.get("name"), "SPDX package.name")
        version = _version(package.get("versionInfo"), "SPDX package.versionInfo")
        purl = None
        references = package.get("externalRefs", [])
        if references is not None and not isinstance(references, list):
            raise UnsupportedSBOM("SPDX package.externalRefs must be an array")
        for reference in references or []:
            if (isinstance(reference, dict)
                    and reference.get("referenceCategory") == "PACKAGE-MANAGER"
                    and reference.get("referenceType") == "purl"):
                candidate = _purl(reference.get("referenceLocator"),
                                  "SPDX externalRefs.referenceLocator")
                if candidate is not None:
                    purl = candidate
                    break
        if not version and purl:
            version = _purl_parts(purl)[1].strip()
        items.append((_identity(purl, None, name), version))
    return _index(items)


def _cyclonedx_components(components):
    if not isinstance(components, list):
        raise UnsupportedSBOM("CycloneDX components must be an array")
    items = []
    for component in components:
        if not isinstance(component, dict):
            raise UnsupportedSBOM("CycloneDX component must be an object")
        name = _text(component.get("name"), "CycloneDX component.name")
        group = component.get("group")
        if group is not None and (not isinstance(group, str) or not group.strip()):
            raise UnsupportedSBOM("CycloneDX component.group must be a non-empty string")
        version = _version(component.get("version"), "CycloneDX component.version")
        purl = _purl(component.get("purl"), "CycloneDX component.purl")
        if not version and purl:
            version = _purl_parts(purl)[1].strip()
        items.append((_identity(purl, group.strip() if group else None, name), version))
    return _index(items)


def parse_inventory(path):
    """Return (format, schema version, {identity: version}) for a supported SBOM."""
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UnsupportedSBOM(f"cannot read SBOM: {exc}") from exc
    if not isinstance(document, dict):
        raise UnsupportedSBOM("SBOM root must be an object")
    spdx = document.get("spdxVersion")
    spec = document.get("specVersion")
    if spdx is not None and spec is None:
        if spdx not in SUPPORTED_SPDX:
            raise UnsupportedSBOM(f"unsupported SPDX version: {spdx}")
        return "spdx", spdx, _spdx_components(document.get("packages"))
    if spec is not None and spdx is None:
        if spec not in SUPPORTED_CYCLONEDX:
            raise UnsupportedSBOM(f"unsupported CycloneDX specVersion: {spec}")
        return "cyclonedx", spec, _cyclonedx_components(document.get("components"))
    raise UnsupportedSBOM("unrecognized SBOM format")


def diff_inventories(before, after):
    """Return added/removed/changed entries sorted by normalized identity."""
    before_ids, after_ids = set(before), set(after)
    return {
        "added": [{"id": key, "version": after[key]} for key in sorted(after_ids - before_ids)],
        "removed": [{"id": key, "version": before[key]} for key in sorted(before_ids - after_ids)],
        "changed": [{"id": key, "before_version": before[key], "after_version": after[key]}
                    for key in sorted(before_ids & after_ids) if before[key] != after[key]],
    }
