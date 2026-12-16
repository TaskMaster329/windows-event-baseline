"""Pydantic request/response models."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


def _normalize_login_email(value: str) -> str:
    """Accept appliance emails including reserved TLDs like .local."""
    email = (value or "").strip().lower()
    if "@" not in email or " " in email:
        raise ValueError("Некорректный email")
    local, _, domain = email.partition("@")
    if not local or not domain or "." not in domain:
        raise ValueError("Некорректный email")
    if len(email) > 255:
        raise ValueError("Email слишком длинный")
    return email


# Not EmailStr: email-validator rejects .local / special-use domains used in on-prem installs.
LoginEmail = Annotated[str, AfterValidator(_normalize_login_email)]


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class ProfileBrief(ORMModel):
    id: str
    code: str
    name: str


class HostOut(ORMModel):
    id: str
    hostname: str
    os_version: str | None = None
    description: str | None = None
    siem_host_ip: str | None = None
    oac_role: str | None = None
    created_at: datetime
    updated_at: datetime
    profiles: list[ProfileBrief] = []
    last_score: float | None = None
    last_analyzed_at: datetime | None = None
    last_critical_missing: int = 0
    last_high_missing: int = 0
    score_delta: float | None = None
    compliance_status: str = "no_data"
    version_count: int = 0


class HostUpdate(BaseModel):
    os_version: str | None = None
    description: str | None = None
    siem_host_ip: str | None = None
    oac_role: str | None = None
    profile_codes: list[str] | None = None


class RequirementIn(BaseModel):
    event_id: int = Field(ge=0, le=65535)
    channel: str = ""
    provider: str = ""
    name: str
    description: str = ""
    category: str = ""
    subcategory: str = ""
    severity: str
    mandatory: bool = True
    applicable: bool = True
    applicability: str = ""
    inclusion_reason: str = ""
    absence_impact: str = ""
    audit_recommendation: str = ""
    doc_url: str = ""
    source: str = ""
    mitre_technique_id: str | None = None
    catalog_id: str | None = None


class RequirementOut(RequirementIn, ORMModel):
    id: str
    profile_id: str
    is_builtin: bool = False
    updated_at: datetime | None = None


class ProfileCreate(BaseModel):
    code: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=2, max_length=255)
    description: str = ""


class ProfileUpdate(BaseModel):
    name: str | None = None
    description: str | None = None


class ProfileOut(ORMModel):
    id: str
    code: str
    name: str
    description: str
    is_builtin: bool
    current_version: int
    requirement_count: int = 0
    host_count: int = 0
    created_at: datetime
    updated_at: datetime


class CatalogCreate(BaseModel):
    event_id: int = Field(ge=0, le=65535)
    channel: str = ""
    provider: str = ""
    name: str
    description: str = ""
    category: str = ""
    subcategory: str = ""
    default_severity: str = "medium"
    audit_recommendation: str = ""
    doc_url: str = ""
    source: str = "manual"
    source_confidence: str = "manual"
    mitre_technique_id: str | None = None
    notes: str = ""


class CatalogUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    category: str | None = None
    subcategory: str | None = None
    default_severity: str | None = None
    audit_recommendation: str | None = None
    doc_url: str | None = None
    source: str | None = None
    source_confidence: str | None = None
    mitre_technique_id: str | None = None
    notes: str | None = None
    channel: str | None = None
    provider: str | None = None


class CatalogOut(ORMModel):
    id: str
    event_id: int
    channel: str
    provider: str
    name: str
    description: str
    category: str
    subcategory: str
    default_severity: str
    audit_recommendation: str
    doc_url: str
    source: str
    source_confidence: str
    mitre_technique_id: str | None = None
    notes: str
    is_builtin: bool
    baseline_profiles: list[str] = []


class AnalysisEventOut(ORMModel):
    id: str
    status: str
    event_id: int
    channel: str
    provider: str
    name: str
    severity: str
    mandatory: bool
    applicable: bool
    category: str
    subcategory: str
    description: str
    inclusion_reason: str
    absence_impact: str
    audit_recommendation: str
    doc_url: str
    source: str
    mitre_technique_id: str | None = None
    ambiguity: bool
    ambiguity_note: str
    profile_codes: list[str] = []


class AnalysisRunOut(ORMModel):
    id: str
    host_id: str
    hostname: str | None = None
    version_number: int
    uploaded_at: datetime
    analyzed_at: datetime
    os_version: str | None = None
    description: str | None = None
    original_filename: str
    row_count: int
    unique_event_count: int
    compliance_score: float | None
    weight_present: int
    weight_total: int
    present_count: int
    missing_count: int
    missing_optional_count: int
    unknown_count: int
    out_of_baseline_count: int
    not_applicable_count: int
    critical_missing: int
    high_missing: int
    medium_missing: int
    low_missing: int
    ambiguous_count: int
    score_delta: float | None = None
    regression_count: int = 0
    profile_codes: list[str] = []
    baseline_versions: dict[str, Any] = {}
    import_errors: list[Any] = []
    status: str
    compliance_status: str = "no_data"


class DiffOut(BaseModel):
    has_previous: bool
    new_events: list[dict]
    removed_events: list[dict]
    new_gaps: list[dict]
    resolved_gaps: list[dict]
    regressions: list[dict]
    improvements: list[dict]
    baseline_changed: bool
    baseline_changes: list[dict]
    score_delta: float | None = None
    note: str = ""


class DashboardOut(BaseModel):
    host_count: int
    analyzed_host_count: int
    average_compliance: float | None
    critical_missing_total: int
    high_missing_total: int
    unknown_total: int
    hosts_with_regression: int
    recent_uploads: list[AnalysisRunOut]
    hosts: list[HostOut]


class SettingOut(BaseModel):
    application_name: str
    app_version: str
    github_repo: str
    database_ok: bool
    storage: dict
    auth_mode: str
    catalog_notice: str
