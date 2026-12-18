"""Normalized schema. Past analysis rows are copies, not live joins to editable baseline text."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import JSON

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    memberships: Mapped[list[OrgMembership]] = relationship(back_populates="organization", cascade="all, delete-orphan")
    hosts: Mapped[list[Host]] = relationship(back_populates="organization")


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(255), default="")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    is_superadmin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    memberships: Mapped[list[OrgMembership]] = relationship(back_populates="user", cascade="all, delete-orphan")


class OrgMembership(Base):
    __tablename__ = "org_memberships"
    __table_args__ = (UniqueConstraint("organization_id", "user_id", name="uq_org_user"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(32), default="analyst")  # owner | admin | analyst
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    organization: Mapped[Organization] = relationship(back_populates="memberships")
    user: Mapped[User] = relationship(back_populates="memberships")


class Host(Base):
    __tablename__ = "hosts"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "hostname_normalized",
            "platform",
            name="uq_org_hostname_platform",
        ),
        Index("ix_hosts_org_hostname", "organization_id", "hostname_normalized"),
        Index("ix_hosts_platform", "platform"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    hostname_normalized: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    # Event Analyzer mode: linux (LEBA) or windows (WEBA).
    platform: Mapped[str] = mapped_column(String(16), nullable=False, default="windows")
    os_version: Mapped[str | None] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    # IPv4/IPv6 used as eventsource_ipv4 in SIEM KQL (HOST_IP).
    siem_host_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # OAC role: domain_controller, domain_member, standalone. Empty means infer from profiles.
    oac_role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    organization: Mapped[Organization] = relationship(back_populates="hosts")
    assignments: Mapped[list[HostProfileAssignment]] = relationship(back_populates="host", cascade="all, delete-orphan")
    runs: Mapped[list[AnalysisRun]] = relationship(back_populates="host")


class BaselineProfile(Base):
    __tablename__ = "baseline_profiles"
    __table_args__ = (Index("ix_baseline_profiles_platform", "platform"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    code: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    platform: Mapped[str] = mapped_column(String(16), nullable=False, default="windows")
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    current_version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    requirements: Mapped[list[BaselineRequirement]] = relationship(back_populates="profile", cascade="all, delete-orphan")
    versions: Mapped[list[BaselineVersion]] = relationship(back_populates="profile", cascade="all, delete-orphan")
    assignments: Mapped[list[HostProfileAssignment]] = relationship(back_populates="profile")


class HostProfileAssignment(Base):
    __tablename__ = "host_profile_assignments"
    __table_args__ = (UniqueConstraint("host_id", "profile_id", name="uq_host_profile"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    profile_id: Mapped[str] = mapped_column(ForeignKey("baseline_profiles.id", ondelete="RESTRICT"), index=True)
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    host: Mapped[Host] = relationship(back_populates="assignments")
    profile: Mapped[BaselineProfile] = relationship(back_populates="assignments")


class MitreTechnique(Base):
    __tablename__ = "mitre_techniques"

    technique_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    tactic: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    detection_notes: Mapped[str] = mapped_column(Text, default="")
    url: Mapped[str] = mapped_column(String(512), default="")


class EventCatalog(Base):
    __tablename__ = "event_catalog"
    __table_args__ = (
        UniqueConstraint("event_id", "channel", "provider", name="uq_event_natural"),
        Index("ix_event_catalog_event_id", "event_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    event_id: Mapped[int] = mapped_column(Integer, nullable=False)
    channel: Mapped[str] = mapped_column(String(255), default="")
    provider: Mapped[str] = mapped_column(String(255), default="")
    name: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(128), default="", index=True)
    subcategory: Mapped[str] = mapped_column(String(128), default="")
    default_severity: Mapped[str] = mapped_column(String(16), default="medium")
    audit_recommendation: Mapped[str] = mapped_column(Text, default="")
    doc_url: Mapped[str] = mapped_column(String(1024), default="")
    source: Mapped[str] = mapped_column(String(512), default="")
    source_confidence: Mapped[str] = mapped_column(String(32), default="official")
    mitre_technique_id: Mapped[str | None] = mapped_column(ForeignKey("mitre_techniques.technique_id"), nullable=True)
    notes: Mapped[str] = mapped_column(Text, default="")
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    mitre: Mapped[MitreTechnique | None] = relationship()


class BaselineVersion(Base):
    __tablename__ = "baseline_versions"
    __table_args__ = (
        UniqueConstraint("profile_id", "version_number", name="uq_baseline_version"),
        Index("ix_baseline_versions_profile", "profile_id", "version_number"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    profile_id: Mapped[str] = mapped_column(ForeignKey("baseline_profiles.id", ondelete="CASCADE"), index=True)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    changelog: Mapped[str] = mapped_column(Text, default="")
    snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    profile: Mapped[BaselineProfile] = relationship(back_populates="versions")


class BaselineRequirement(Base):
    __tablename__ = "baseline_requirements"
    __table_args__ = (Index("ix_requirement_profile_event", "profile_id", "event_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    profile_id: Mapped[str] = mapped_column(ForeignKey("baseline_profiles.id", ondelete="CASCADE"), index=True)
    catalog_id: Mapped[str | None] = mapped_column(ForeignKey("event_catalog.id", ondelete="RESTRICT"), nullable=True)
    event_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    channel: Mapped[str] = mapped_column(String(255), default="")
    provider: Mapped[str] = mapped_column(String(255), default="")
    name: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(128), default="")
    subcategory: Mapped[str] = mapped_column(String(128), default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    mandatory: Mapped[bool] = mapped_column(Boolean, default=True)
    applicable: Mapped[bool] = mapped_column(Boolean, default=True)
    applicability: Mapped[str] = mapped_column(Text, default="Профиль хоста")
    inclusion_reason: Mapped[str] = mapped_column(Text, default="")
    absence_impact: Mapped[str] = mapped_column(Text, default="")
    audit_recommendation: Mapped[str] = mapped_column(Text, default="")
    doc_url: Mapped[str] = mapped_column(String(1024), default="")
    source: Mapped[str] = mapped_column(String(512), default="")
    source_confidence: Mapped[str] = mapped_column(String(32), default="official")
    mitre_technique_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    profile: Mapped[BaselineProfile] = relationship(back_populates="requirements")
    catalog: Mapped[EventCatalog | None] = relationship()


class AnalysisRun(Base):
    __tablename__ = "analysis_runs"
    __table_args__ = (
        UniqueConstraint("host_id", "version_number", name="uq_host_analysis_version"),
        Index("ix_analysis_runs_time", "analyzed_at"),
        Index("ix_analysis_runs_host_time", "host_id", "analyzed_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    analyzed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    os_version: Mapped[str | None] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    csv_path: Mapped[str] = mapped_column(String(1024), default="")
    csv_sha256: Mapped[str] = mapped_column(String(64), default="")
    original_filename: Mapped[str] = mapped_column(String(512), default="")
    source_files: Mapped[list] = mapped_column(JSON, default=list)
    file_count: Mapped[int] = mapped_column(Integer, default=1)
    row_count: Mapped[int] = mapped_column(Integer, default=0)
    unique_event_count: Mapped[int] = mapped_column(Integer, default=0)
    delimiter: Mapped[str] = mapped_column(String(8), default=",")
    encoding: Mapped[str] = mapped_column(String(32), default="utf-8")
    compliance_score: Mapped[float | None] = mapped_column(Float)
    weight_present: Mapped[int] = mapped_column(Integer, default=0)
    weight_total: Mapped[int] = mapped_column(Integer, default=0)
    present_count: Mapped[int] = mapped_column(Integer, default=0)
    missing_count: Mapped[int] = mapped_column(Integer, default=0)
    missing_optional_count: Mapped[int] = mapped_column(Integer, default=0)
    unknown_count: Mapped[int] = mapped_column(Integer, default=0)
    out_of_baseline_count: Mapped[int] = mapped_column(Integer, default=0)
    not_applicable_count: Mapped[int] = mapped_column(Integer, default=0)
    critical_missing: Mapped[int] = mapped_column(Integer, default=0)
    high_missing: Mapped[int] = mapped_column(Integer, default=0)
    medium_missing: Mapped[int] = mapped_column(Integer, default=0)
    low_missing: Mapped[int] = mapped_column(Integer, default=0)
    ambiguous_count: Mapped[int] = mapped_column(Integer, default=0)
    score_delta: Mapped[float | None] = mapped_column(Float)
    regression_count: Mapped[int] = mapped_column(Integer, default=0)
    baseline_fingerprint: Mapped[str] = mapped_column(String(64), default="")
    profile_codes: Mapped[list] = mapped_column(JSON, default=list)
    baseline_versions: Mapped[dict] = mapped_column(JSON, default=dict)
    import_errors: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(32), default="completed")

    host: Mapped[Host] = relationship(back_populates="runs")
    events: Mapped[list[AnalysisEvent]] = relationship(back_populates="run", cascade="all, delete-orphan")
    snapshot: Mapped[AnalysisSnapshot | None] = relationship(back_populates="run", cascade="all, delete-orphan", uselist=False)
    recommendations: Mapped[list[Recommendation]] = relationship(back_populates="run", cascade="all, delete-orphan")


class AnalysisEvent(Base):
    __tablename__ = "analysis_events"
    __table_args__ = (
        Index("ix_analysis_events_run_status", "run_id", "status"),
        Index("ix_analysis_events_event_id", "event_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    event_id: Mapped[int] = mapped_column(Integer, nullable=False)
    channel: Mapped[str] = mapped_column(String(255), default="")
    provider: Mapped[str] = mapped_column(String(255), default="")
    name: Mapped[str] = mapped_column(String(512), default="")
    severity: Mapped[str] = mapped_column(String(16), default="")
    mandatory: Mapped[bool] = mapped_column(Boolean, default=False)
    applicable: Mapped[bool] = mapped_column(Boolean, default=True)
    category: Mapped[str] = mapped_column(String(128), default="")
    subcategory: Mapped[str] = mapped_column(String(128), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    inclusion_reason: Mapped[str] = mapped_column(Text, default="")
    absence_impact: Mapped[str] = mapped_column(Text, default="")
    audit_recommendation: Mapped[str] = mapped_column(Text, default="")
    doc_url: Mapped[str] = mapped_column(String(1024), default="")
    source: Mapped[str] = mapped_column(String(512), default="")
    mitre_technique_id: Mapped[str | None] = mapped_column(String(32))
    ambiguity: Mapped[bool] = mapped_column(Boolean, default=False)
    ambiguity_note: Mapped[str] = mapped_column(Text, default="")
    profile_codes: Mapped[list] = mapped_column(JSON, default=list)
    catalog_id: Mapped[str | None] = mapped_column(ForeignKey("event_catalog.id", ondelete="RESTRICT"), nullable=True)
    requirement_key: Mapped[str] = mapped_column(String(512), default="")

    run: Mapped[AnalysisRun] = relationship(back_populates="events")


class AnalysisSnapshot(Base):
    __tablename__ = "analysis_snapshots"

    run_id: Mapped[str] = mapped_column(ForeignKey("analysis_runs.id", ondelete="CASCADE"), primary_key=True)
    detected: Mapped[list] = mapped_column(JSON, default=list)
    requirements: Mapped[list] = mapped_column(JSON, default=list)
    baseline_versions: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    run: Mapped[AnalysisRun] = relationship(back_populates="snapshot")


class AnalysisDiff(Base):
    __tablename__ = "analysis_diffs"
    __table_args__ = (Index("ix_analysis_diffs_run", "run_id", "is_auto"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True)
    base_run_id: Mapped[str | None] = mapped_column(ForeignKey("analysis_runs.id", ondelete="SET NULL"), nullable=True)
    is_auto: Mapped[bool] = mapped_column(Boolean, default=True)
    baseline_changed: Mapped[bool] = mapped_column(Boolean, default=False)
    score_delta: Mapped[float | None] = mapped_column(Float)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Recommendation(Base):
    __tablename__ = "recommendations"
    __table_args__ = (Index("ix_recommendations_run", "run_id", "category"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True)
    analysis_event_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    event_id: Mapped[int | None] = mapped_column(Integer)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    basis: Mapped[str] = mapped_column(String(64), default="")

    run: Mapped[AnalysisRun] = relationship(back_populates="recommendations")


class ApplicationSetting(Base):
    __tablename__ = "application_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class UpdateHistory(Base):
    __tablename__ = "update_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    from_version: Mapped[str] = mapped_column(String(64), default="")
    to_version: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[str] = mapped_column(String(32), default="requested")
    backup_path: Mapped[str] = mapped_column(String(1024), default="")
    details: Mapped[dict] = mapped_column(JSON, default=dict)


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_log_created", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(64), default="")
    entity_id: Mapped[str] = mapped_column(String(64), default="")
    details: Mapped[dict] = mapped_column(JSON, default=dict)
