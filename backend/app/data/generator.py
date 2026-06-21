"""
Synthetic data generator for multi-platform identity data.
Generates realistic users, groups, roles, permissions, access events, and API tokens.
"""
import random
import uuid
from datetime import datetime, timedelta
from typing import List, Dict, Tuple
from faker import Faker
from app.models.identity import (
    Platform, AccountType, AccountStatus, PlatformAccount,
    UnifiedIdentity, GroupMembership, AccessEvent, APIToken
)
from app.config import settings

fake = Faker()
Faker.seed(42)
random.seed(42)

# ─── Platform-specific role/permission definitions ───

AD_ROLES = [
    "Domain Users", "Domain Admins", "Enterprise Admins",
    "Schema Admins", "DNS Admins", "Backup Operators",
    "Account Operators", "Server Operators", "Print Operators",
    "Help Desk", "IT Support", "Remote Desktop Users"
]
AD_GROUPS = [
    "Engineering", "Finance", "HR", "Marketing", "Sales",
    "DevOps", "Security", "Compliance", "Infrastructure",
    "Executive", "Contractors", "IT-Operations"
]

AWS_ROLES = [
    "AdministratorAccess", "PowerUserAccess", "ReadOnlyAccess",
    "AmazonS3FullAccess", "AmazonEC2FullAccess", "IAMFullAccess",
    "AWSLambdaFullAccess", "AmazonRDSFullAccess", "CloudWatchFullAccess",
    "AmazonVPCFullAccess", "SecurityAudit", "ViewOnlyAccess",
    "DatabaseAdministrator", "SystemAdministrator", "NetworkAdministrator"
]
AWS_PERMISSIONS = [
    "s3:*", "ec2:*", "iam:*", "lambda:*", "rds:*",
    "s3:GetObject", "s3:PutObject", "ec2:DescribeInstances",
    "logs:*", "cloudwatch:*", "dynamodb:*", "sns:*", "sqs:*"
]

OKTA_ROLES = [
    "Super Administrator", "Organization Administrator",
    "Application Administrator", "Help Desk Administrator",
    "Group Administrator", "Read Only Administrator",
    "Mobile Administrator", "API Access Management Administrator",
    "Report Administrator"
]

SF_ROLES = [
    "System Administrator", "Standard User", "Marketing User",
    "Contract Manager", "Solution Manager", "Read Only",
    "Customer Data Export", "Sales Manager", "Analytics User"
]
SF_PERMISSIONS = [
    "ViewAllData", "ModifyAllData", "ManageUsers", "CustomizeApplication",
    "ViewSetup", "ExportReports", "ManageCustomReportTypes",
    "EditPublicDocuments", "ManageDataIntegrations", "ApiEnabled"
]

SN_ROLES = [
    "admin", "itil", "incident_manager", "problem_manager",
    "change_manager", "asset_manager", "catalog_admin",
    "knowledge_manager", "security_admin", "hr_admin"
]

DEPARTMENTS = [
    "Engineering", "Finance", "Human Resources", "Marketing",
    "Sales", "DevOps", "Security", "Compliance", "IT Operations",
    "Executive", "Data Science", "Product", "Legal", "Support"
]
TITLES = [
    "Software Engineer", "Senior Engineer", "Staff Engineer",
    "Engineering Manager", "Director of Engineering", "VP Engineering",
    "DevOps Engineer", "Security Analyst", "Security Engineer",
    "Data Analyst", "Data Scientist", "Product Manager",
    "System Administrator", "Cloud Architect", "SRE",
    "Financial Analyst", "HR Specialist", "Marketing Manager",
    "Sales Representative", "Support Engineer", "Compliance Officer"
]

LOCATIONS = [
    "New York, US", "San Francisco, US", "London, UK",
    "Mumbai, India", "Singapore, SG", "Berlin, DE",
    "Tokyo, JP", "Sydney, AU", "Toronto, CA", "Paris, FR"
]
SUSPICIOUS_LOCATIONS = [
    "Unknown VPN", "Tor Exit Node", "Proxy Server",
    "Minsk, BY", "Pyongyang, KP"
]


def _gen_ip() -> str:
    return f"{random.randint(10,192)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


def _days_ago(n: int) -> datetime:
    return datetime.utcnow() - timedelta(days=n)


class SyntheticDataGenerator:
    """Generates a complete synthetic enterprise identity dataset."""

    def __init__(self):
        self.identities: List[UnifiedIdentity] = []
        self.groups: List[GroupMembership] = []
        self.access_events: List[AccessEvent] = []
        self.api_tokens: List[APIToken] = []
        self._group_hierarchy: Dict[str, List[str]] = {}

    # ─── Public API ───

    def generate_all(self) -> Dict:
        """Generate all synthetic data and return as dict."""
        self._generate_groups()
        self._generate_identities()
        self._generate_access_events()
        self._generate_api_tokens()
        self._inject_risk_scenarios()
        return {
            "identities": self.identities,
            "groups": self.groups,
            "access_events": self.access_events,
            "api_tokens": self.api_tokens,
        }

    # ─── Group generation ───

    def _generate_groups(self):
        """Create groups with nested hierarchy for each platform."""
        for platform in Platform:
            if platform == Platform.ACTIVE_DIRECTORY:
                names = AD_GROUPS
            elif platform == Platform.AWS_IAM:
                names = ["Developers", "Admins", "ReadOnly", "DataTeam", "Security", "DevOps"]
            elif platform == Platform.OKTA:
                names = ["AllUsers", "Admins", "Developers", "Managers", "Contractors", "SecurityTeam"]
            elif platform == Platform.SALESFORCE:
                names = ["SalesTeam", "MarketingTeam", "SupportTeam", "AdminTeam", "ReadOnly"]
            else:
                names = ["ITILUsers", "Admins", "IncidentManagers", "ChangeManagers", "AssetManagers"]

            parent = None
            for i, name in enumerate(names):
                gid = f"{platform.value.lower().replace(' ', '_')}_{name.lower()}"
                is_admin = "admin" in name.lower()
                grp = GroupMembership(
                    group_id=gid,
                    group_name=f"{platform.value} - {name}",
                    platform=platform,
                    parent_group=parent if i > 0 and random.random() < 0.3 else None,
                    permissions=random.sample(AWS_PERMISSIONS, k=random.randint(1, 3)) if platform == Platform.AWS_IAM else [],
                    is_admin_group=is_admin,
                )
                self.groups.append(grp)
                if i > 0 and random.random() < 0.3:
                    parent = gid
                else:
                    parent = gid if random.random() < 0.2 else parent

        # Create hidden nested admin paths (Case 2 scenario)
        hidden = GroupMembership(
            group_id="ad_nested_hidden_admin",
            group_name="Active Directory - Nested Hidden Admin",
            platform=Platform.ACTIVE_DIRECTORY,
            parent_group="active_directory_it-operations",
            permissions=["Domain Admin"],
            is_admin_group=True,
        )
        self.groups.append(hidden)

    # ─── Identity generation ───

    def _generate_identities(self):
        """Generate user and service account identities."""
        # Regular users
        for i in range(settings.NUM_USERS):
            name = fake.name()
            email = f"{name.lower().replace(' ', '.')}@enterprise.com"
            dept = random.choice(DEPARTMENTS)
            title = random.choice(TITLES)
            hire_date = _days_ago(random.randint(30, 2000))
            acct_type = AccountType.CONTRACTOR if random.random() < 0.08 else AccountType.USER

            # Decide how many platforms this user has (identity sprawl)
            num_platforms = self._weighted_platform_count()
            platforms = random.sample(list(Platform), k=num_platforms)

            accounts = []
            for plat in platforms:
                accounts.append(self._create_platform_account(name, email, plat, dept))

            uid = f"uid-{i:04d}"
            identity = UnifiedIdentity(
                identity_id=uid,
                display_name=name,
                email=email,
                department=dept,
                title=title,
                account_type=acct_type,
                manager=fake.name() if random.random() < 0.8 else None,
                hire_date=hire_date,
                accounts=accounts,
                platform_count=len(accounts),
                total_roles=sum(len(a.roles) for a in accounts),
                total_permissions=sum(len(a.permissions) for a in accounts),
                admin_count=sum(1 for a in accounts if a.is_admin),
            )
            identity.is_high_privilege = identity.admin_count >= 2
            self.identities.append(identity)

        # Service accounts
        for i in range(settings.NUM_SERVICE_ACCOUNTS):
            svc_name = f"svc-{random.choice(['etl','api','batch','sync','backup','monitor','deploy','scan'])}-{random.choice(['prod','staging','dev'])}"
            email = f"{svc_name}@enterprise.com"
            platforms = random.sample(list(Platform), k=random.randint(1, 3))
            accounts = []
            for plat in platforms:
                acct = self._create_platform_account(svc_name, email, plat, "IT Operations", is_service=True)
                accounts.append(acct)

            uid = f"svc-{i:04d}"
            identity = UnifiedIdentity(
                identity_id=uid,
                display_name=svc_name,
                email=email,
                department="IT Operations",
                title="Service Account",
                account_type=AccountType.SERVICE,
                hire_date=_days_ago(random.randint(100, 1500)),
                accounts=accounts,
                platform_count=len(accounts),
                total_roles=sum(len(a.roles) for a in accounts),
                total_permissions=sum(len(a.permissions) for a in accounts),
                admin_count=sum(1 for a in accounts if a.is_admin),
            )
            identity.is_high_privilege = identity.admin_count >= 1
            self.identities.append(identity)

    def _weighted_platform_count(self) -> int:
        """Most users on 1-2 platforms, some on 3-5 (sprawl)."""
        r = random.random()
        if r < 0.3:
            return 1
        elif r < 0.6:
            return 2
        elif r < 0.8:
            return 3
        elif r < 0.93:
            return 4
        else:
            return 5

    def _create_platform_account(self, name: str, email: str, platform: Platform, dept: str, is_service: bool = False) -> PlatformAccount:
        """Create a single platform account with realistic attributes."""
        created = _days_ago(random.randint(30, 1500))
        last_login = _days_ago(random.randint(0, 200)) if random.random() < 0.85 else None

        if platform == Platform.ACTIVE_DIRECTORY:
            roles = random.sample(AD_ROLES, k=random.randint(1, 3))
            groups = random.sample(AD_GROUPS, k=random.randint(1, 3))
            perms = []
            is_admin = "Domain Admins" in roles or "Enterprise Admins" in roles
        elif platform == Platform.AWS_IAM:
            roles = random.sample(AWS_ROLES, k=random.randint(1, 3))
            groups = []
            perms = random.sample(AWS_PERMISSIONS, k=random.randint(1, 5))
            is_admin = "AdministratorAccess" in roles or "IAMFullAccess" in roles
        elif platform == Platform.OKTA:
            roles = random.sample(OKTA_ROLES, k=random.randint(1, 2))
            groups = []
            perms = []
            is_admin = "Super Administrator" in roles or "Organization Administrator" in roles
        elif platform == Platform.SALESFORCE:
            roles = random.sample(SF_ROLES, k=random.randint(1, 2))
            groups = []
            perms = random.sample(SF_PERMISSIONS, k=random.randint(1, 4))
            is_admin = "System Administrator" in roles or "ModifyAllData" in perms
        else:  # ServiceNow
            roles = random.sample(SN_ROLES, k=random.randint(1, 2))
            groups = []
            perms = []
            is_admin = "admin" in roles or "security_admin" in roles

        # Service accounts more likely to be admin
        if is_service and random.random() < 0.4:
            is_admin = True

        username = name.lower().replace(" ", ".") if not is_service else name

        return PlatformAccount(
            account_id=str(uuid.uuid4())[:12],
            platform=platform,
            username=username,
            email=email,
            status=random.choice([AccountStatus.ACTIVE] * 9 + [AccountStatus.INACTIVE]),
            roles=roles,
            groups=groups,
            permissions=perms,
            is_admin=is_admin,
            created_at=created,
            last_login=last_login,
            mfa_enabled=random.random() < 0.75,
        )

    # ─── Access events ───

    def _generate_access_events(self):
        """Generate access events for behavioral analysis."""
        for identity in self.identities:
            num_events = random.randint(5, 50)
            for _ in range(num_events):
                plat = random.choice(identity.accounts).platform
                actions = ["login", "read", "write", "admin_action", "api_call", "export", "config_change"]
                resources = ["user_data", "config", "database", "api_endpoint", "admin_console", "reports", "credentials"]
                ts = _days_ago(random.randint(0, 90)) + timedelta(hours=random.randint(0, 23), minutes=random.randint(0, 59))
                loc = random.choice(LOCATIONS)
                ip = _gen_ip()

                indicators = []
                if random.random() < 0.05:
                    loc = random.choice(SUSPICIOUS_LOCATIONS)
                    indicators.append("suspicious_location")
                if random.random() < 0.03:
                    indicators.append("off_hours_access")
                if random.random() < 0.02:
                    indicators.append("unusual_resource")

                evt = AccessEvent(
                    event_id=str(uuid.uuid4())[:12],
                    identity_id=identity.identity_id,
                    platform=plat,
                    action=random.choice(actions),
                    resource=random.choice(resources),
                    timestamp=ts,
                    ip_address=ip,
                    location=loc,
                    is_successful=random.random() < 0.95,
                    risk_indicators=indicators,
                )
                self.access_events.append(evt)

    # ─── API tokens ───

    def _generate_api_tokens(self):
        """Generate API tokens, some dangerously old."""
        for identity in self.identities:
            if random.random() < 0.3:
                num_tokens = random.randint(1, 4)
                for _ in range(num_tokens):
                    plat = random.choice(identity.accounts).platform
                    created = _days_ago(random.randint(10, 800))
                    last_rotated = created + timedelta(days=random.randint(0, 400)) if random.random() < 0.6 else None
                    expires = created + timedelta(days=random.randint(90, 365)) if random.random() < 0.5 else None

                    tok = APIToken(
                        token_id=str(uuid.uuid4())[:12],
                        identity_id=identity.identity_id,
                        platform=plat,
                        created_at=created,
                        last_rotated=last_rotated,
                        expires_at=expires,
                        scope=random.choice(["read", "write", "admin", "full_access"]),
                        is_active=random.random() < 0.8,
                    )
                    self.api_tokens.append(tok)

    # ─── Risk scenario injection ───

    def _inject_risk_scenarios(self):
        """Inject specific high-risk scenarios for realistic demo."""
        if len(self.identities) < 10:
            return

        # Scenario 1: Offboarding failure — contractor with disabled AD but active elsewhere
        contractor = self.identities[5]
        contractor.account_type = AccountType.CONTRACTOR
        contractor.display_name = "Alex Rivera (Contractor)"
        for acct in contractor.accounts:
            if acct.platform == Platform.ACTIVE_DIRECTORY:
                acct.status = AccountStatus.DEPROVISIONED
            else:
                acct.status = AccountStatus.ACTIVE
                acct.is_admin = True

        # Scenario 2: Hidden privilege escalation via nested groups
        hidden_user = self.identities[8]
        hidden_user.display_name = "Jordan Lee"
        for acct in hidden_user.accounts:
            if acct.platform == Platform.ACTIVE_DIRECTORY:
                acct.groups.append("IT-Operations")
                acct.roles = ["Domain Users"]  # Looks harmless

        # Scenario 3: Forgotten API token (2+ years old)
        token_user = self.identities[12]
        old_token = APIToken(
            token_id="tok-forgotten",
            identity_id=token_user.identity_id,
            platform=Platform.SALESFORCE,
            created_at=_days_ago(800),
            last_rotated=_days_ago(750),
            expires_at=None,
            scope="full_access",
            is_active=True,
        )
        self.api_tokens.append(old_token)

        # Scenario 4: Temporary admin still active
        temp_admin = self.identities[15]
        temp_admin.display_name = "Morgan Chen"
        for acct in temp_admin.accounts:
            acct.is_admin = True
            acct.roles = (
                ["Domain Admins"] if acct.platform == Platform.ACTIVE_DIRECTORY
                else ["AdministratorAccess"] if acct.platform == Platform.AWS_IAM
                else ["Super Administrator"] if acct.platform == Platform.OKTA
                else acct.roles
            )
        # Ensure Morgan is on many platforms
        existing_platforms = {a.platform for a in temp_admin.accounts}
        for plat in Platform:
            if plat not in existing_platforms:
                temp_admin.accounts.append(self._create_platform_account(
                    temp_admin.display_name, temp_admin.email, plat, temp_admin.department
                ))
                temp_admin.accounts[-1].is_admin = True

        temp_admin.platform_count = len(temp_admin.accounts)
        temp_admin.admin_count = sum(1 for a in temp_admin.accounts if a.is_admin)
        temp_admin.is_high_privilege = True

        # Scenario 5: Super sprawled user across all 5 platforms with high privileges
        sprawl_user = self.identities[20]
        sprawl_user.display_name = "John Smith"
        existing = {a.platform for a in sprawl_user.accounts}
        for plat in Platform:
            if plat not in existing:
                sprawl_user.accounts.append(self._create_platform_account(
                    "John Smith", sprawl_user.email, plat, sprawl_user.department
                ))
        for acct in sprawl_user.accounts:
            acct.is_admin = True
            acct.last_login = _days_ago(random.randint(0, 5))
        sprawl_user.platform_count = 5
        sprawl_user.admin_count = 5
        sprawl_user.is_high_privilege = True


# Singleton generator
_generator = None
_data = None

def get_synthetic_data() -> Dict:
    """Get or create synthetic data (singleton)."""
    global _generator, _data
    if _data is None:
        _generator = SyntheticDataGenerator()
        _data = _generator.generate_all()
    return _data
