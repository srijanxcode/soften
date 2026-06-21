"""
Pydantic models for identity data structures.
"""
from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime
from enum import Enum


class Platform(str, Enum):
    ACTIVE_DIRECTORY = "Active Directory"
    AWS_IAM = "AWS IAM"
    OKTA = "Okta"
    SALESFORCE = "Salesforce"
    SERVICENOW = "ServiceNow"


class AccountType(str, Enum):
    USER = "user"
    SERVICE = "service_account"
    CONTRACTOR = "contractor"


class AccountStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    SUSPENDED = "suspended"
    DEPROVISIONED = "deprovisioned"


class PlatformAccount(BaseModel):
    """Represents a single account on a specific platform."""
    account_id: str
    platform: Platform
    username: str
    email: Optional[str] = None
    status: AccountStatus = AccountStatus.ACTIVE
    roles: List[str] = []
    groups: List[str] = []
    permissions: List[str] = []
    is_admin: bool = False
    created_at: datetime
    last_login: Optional[datetime] = None
    mfa_enabled: bool = True
    api_tokens: List[Dict[str, Any]] = []


class UnifiedIdentity(BaseModel):
    """Consolidated identity across all platforms."""
    identity_id: str
    display_name: str
    email: str
    department: str
    title: str
    account_type: AccountType = AccountType.USER
    manager: Optional[str] = None
    hire_date: datetime
    accounts: List[PlatformAccount] = []
    
    # Computed fields
    platform_count: int = 0
    total_roles: int = 0
    total_permissions: int = 0
    admin_count: int = 0
    is_high_privilege: bool = False
    risk_score: float = 0.0
    risk_level: str = "low"
    anomaly_score: float = 0.0
    is_anomalous: bool = False


class GroupMembership(BaseModel):
    """Represents group hierarchy and membership."""
    group_id: str
    group_name: str
    platform: Platform
    parent_group: Optional[str] = None
    members: List[str] = []
    permissions: List[str] = []
    is_admin_group: bool = False


class AccessEvent(BaseModel):
    """Represents an access event for behavioral analysis."""
    event_id: str
    identity_id: str
    platform: Platform
    action: str
    resource: str
    timestamp: datetime
    ip_address: str
    location: str
    is_successful: bool = True
    risk_indicators: List[str] = []


class APIToken(BaseModel):
    """Represents an API token or credential."""
    token_id: str
    identity_id: str
    platform: Platform
    created_at: datetime
    last_rotated: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    scope: str = "read"
    is_active: bool = True
