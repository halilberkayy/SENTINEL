"""MITRE ATT&CK coverage aggregated from stored scans."""

import logging

from fastapi import APIRouter

from ..state import scan_manager

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/api/mitre/matrix")
async def get_mitre_matrix():
    """Return MITRE ATT&CK tactic/technique coverage aggregated from persisted scans.

    Each tactic carries the techniques the stored findings map to, in the same
    shape as the enterprise ``/api/v1/threats/mitre-matrix`` heatmap, so the
    ATT&CK map page works against the local dashboard too.
    """
    from sentinel_dast.reporting.mitre_attack_mapper import TACTICS, VULN_TO_TECHNIQUE

    scans = scan_manager.get_recent_scans(limit=100)
    technique_hits: dict[str, int] = {}
    technique_info: dict[str, dict[str, str]] = {}
    for scan in scans:
        for mod in scan.get("results", []) or []:
            for v in mod.get("vulnerabilities", []) or []:
                vtype = str(v.get("type") or "").lower().strip()
                for tech in VULN_TO_TECHNIQUE.get(vtype) or []:
                    tid = str(tech.get("id") or "") if isinstance(tech, dict) else str(tech)
                    if not tid:
                        continue
                    technique_hits[tid] = technique_hits.get(tid, 0) + 1
                    if isinstance(tech, dict):
                        technique_info.setdefault(
                            tid, {"name": str(tech.get("name") or tid), "tactic": str(tech.get("tactic") or "")}
                        )

    tactics_list = []
    for tactic_id, tactic_info in TACTICS.items():
        name = tactic_info["name"] if isinstance(tactic_info, dict) else str(tactic_info)
        techniques = [
            {"id": tid, "name": info["name"], "count": technique_hits[tid]}
            for tid, info in sorted(technique_info.items())
            if info["tactic"] == tactic_id
        ]
        tactics_list.append({"id": tactic_id, "name": name, "techniques": techniques})

    return {
        "tactics": tactics_list,
        "mapped_vuln_types": len(VULN_TO_TECHNIQUE),
        "technique_hits": technique_hits,
        "total_hits": sum(technique_hits.values()),
        "total_techniques_covered": len(technique_hits),
        "scans_analyzed": len(scans),
    }
