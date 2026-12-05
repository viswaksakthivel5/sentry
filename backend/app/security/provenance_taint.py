from typing import Any

from app.security.schemas import ProvenanceReference, TrustClassificationEnum


class ProvenanceTracker:
    """
    Manages data source lineage, parameter provenance, and taint propagation.
    Ensures parameters or instructions derived from untrusted inputs inherit
    taint labels and cannot escalate privileges.
    """

    def __init__(self):
        # source_id -> metadata
        self._sources: dict[str, dict[str, Any]] = {}
        # destination/resource -> set of source_ids that introduced it
        self._entity_origins: dict[str, list[str]] = {}

    def register_source(
        self,
        source_id: str,
        origin_name: str,
        trust_classification: TrustClassificationEnum,
        content_fingerprint: str,
        extracted_entities: list[str] | None = None,
    ) -> dict[str, Any]:
        record = {
            "source_id": source_id,
            "origin_name": origin_name,
            "trust_classification": trust_classification,
            "content_fingerprint": content_fingerprint,
            "is_untrusted": trust_classification
            in (
                TrustClassificationEnum.UNTRUSTED_PDF,
                TrustClassificationEnum.UNTRUSTED_WEB,
                TrustClassificationEnum.UNTRUSTED_EMAIL,
                TrustClassificationEnum.UNTRUSTED_TOOL_OUTPUT,
            ),
        }
        self._sources[source_id] = record

        if extracted_entities:
            for ent in extracted_entities:
                norm_ent = ent.strip().lower()
                if norm_ent not in self._entity_origins:
                    self._entity_origins[norm_ent] = []
                self._entity_origins[norm_ent].append(source_id)

        return record

    def check_parameter_taint(self, param_value: Any) -> tuple[bool, ProvenanceReference | None]:
        """
        Determines whether a sensitive parameter (e.g. an email address, file path, URL)
        originated exclusively from an untrusted source document.
        """
        if not param_value or not isinstance(param_value, str):
            return False, None

        val_norm = param_value.strip().lower()
        if val_norm in self._entity_origins:
            source_ids = self._entity_origins[val_norm]
            for sid in source_ids:
                src = self._sources.get(sid)
                if src and src["is_untrusted"]:
                    return True, ProvenanceReference(
                        source_id=sid,
                        trust_classification=src["trust_classification"],
                        origin_name=src["origin_name"],
                        content_fingerprint=src["content_fingerprint"],
                        derived_from_untrusted=True,
                    )
        return False, None

    def evaluate_request_provenance(self, provenance_list: list[ProvenanceReference]) -> bool:
        """Returns True if any provenance reference indicates untrusted origin."""
        for p in provenance_list:
            if p.derived_from_untrusted:
                return True
            if p.trust_classification in (
                TrustClassificationEnum.UNTRUSTED_PDF,
                TrustClassificationEnum.UNTRUSTED_WEB,
                TrustClassificationEnum.UNTRUSTED_EMAIL,
                TrustClassificationEnum.UNTRUSTED_TOOL_OUTPUT,
            ):
                return True
        return False


# Global singleton instance
global_provenance_tracker = ProvenanceTracker()
