"""Device evidence matching by the directory device identifier."""

import asyncio
from uuid import UUID

from auditor.graph import Graph, identifiers_match
from auditor.registry import Domain

DEVICE_SOURCES = {
    Domain.ENTRA_DEVICES: "deviceId",
    Domain.MANAGED_DEVICES: "azureADDeviceId",
    Domain.ENDPOINT_MACHINES: "aadDeviceId",
}


async def correlate_device(graph: Graph, tenant_id: UUID, device_id: UUID):
    results = await asyncio.gather(
        *(graph.collect(tenant_id, domain, 50, None) for domain in DEVICE_SOURCES)
    )
    sources = {}
    for result in results:
        field = DEVICE_SOURCES[result.domain]
        matches = [
            row.model_dump(mode="json")
            for row in result.evidence
            if identifiers_match(row.configured.get(field), str(device_id))
        ]
        if len(matches) > 1:
            state = "ambiguous"
        elif len(matches) == 1:
            state = "exact_identifier_observed"
        elif result.inventory_complete and result.projected_properties_complete:
            state = "not_observed_in_inventory"
        else:
            state = "unknown"
        sources[result.domain] = {
            "match_state": state,
            "records": matches,
            "inventory_complete": result.inventory_complete,
            "projected_properties_complete": result.projected_properties_complete,
            "limitation": result.limitation,
            "source": result.source,
            "evidence_category": result.evidence_category,
            "collected_at": result.completed_at.isoformat(),
        }
    if any(item["match_state"] == "ambiguous" for item in sources.values()):
        confidence = "ambiguous"
    elif all(
        item["match_state"] == "exact_identifier_observed"
        and item["inventory_complete"]
        and item["projected_properties_complete"]
        for item in sources.values()
    ):
        confidence = "high_for_identifier_match"
    else:
        confidence = "incomplete"
    return {
        "tenant_id": str(tenant_id),
        "device_id": str(device_id),
        "method": "exact_entra_device_id",
        "confidence": confidence,
        "sources": sources,
        "limitations": [
            "Each provider scan is bounded to 50 records. Provider telemetry freshness and collection time can differ."
        ],
    }
