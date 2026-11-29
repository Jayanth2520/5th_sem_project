"""
SENTINEL Simulation - Company Data
Defines fictional company structure: departments, employees, roles, assets, and permissions.
All data is entirely fictional and used only for simulation purposes.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Set
from enum import Enum


class AssetClassification(Enum):
    PUBLIC = "Public"
    CONFIDENTIAL = "Confidential"
    RESTRICTED = "Restricted"
    TOP_SECRET = "Top Secret"


class Department(Enum):
    ENGINEERING = "Engineering"
    FINANCE = "Finance"
    HR = "Human Resources"
    LEGAL = "Legal"
    MARKETING = "Marketing"
    EXECUTIVE = "Executive"
    IT_SECURITY = "IT Security"
    OPERATIONS = "Operations"


@dataclass
class Employee:
    employee_id: str
    name: str
    role: str
    department: Department
    clearance_level: AssetClassification
    allowed_departments: List[Department]
    is_contractor: bool = False
    is_restricted: bool = False  # Set to True by Incident Response Agent (simulation only)

    def can_access_asset(self, asset: "Asset") -> bool:
        """Check if employee can access asset based on role-based permissions."""
        if self.is_restricted:
            return False
        # Check department access
        if asset.owning_department not in self.allowed_departments:
            return False
        # Check clearance level
        clearance_order = [
            AssetClassification.PUBLIC,
            AssetClassification.CONFIDENTIAL,
            AssetClassification.RESTRICTED,
            AssetClassification.TOP_SECRET,
        ]
        employee_level = clearance_order.index(self.clearance_level)
        asset_level = clearance_order.index(asset.classification)
        return employee_level >= asset_level


@dataclass
class Asset:
    asset_id: str
    name: str
    description: str
    classification: AssetClassification
    owning_department: Department
    tags: List[str] = field(default_factory=list)


# ── Fictional Employees ─────────────────────────────────────────────────────

EMPLOYEES: Dict[str, Employee] = {
    "EMP001": Employee(
        employee_id="EMP001",
        name="Alice Morgan",
        role="Senior Software Engineer",
        department=Department.ENGINEERING,
        clearance_level=AssetClassification.CONFIDENTIAL,
        allowed_departments=[Department.ENGINEERING, Department.OPERATIONS],
    ),
    "EMP002": Employee(
        employee_id="EMP002",
        name="Bob Carver",
        role="Financial Analyst",
        department=Department.FINANCE,
        clearance_level=AssetClassification.RESTRICTED,
        allowed_departments=[Department.FINANCE, Department.EXECUTIVE],
    ),
    "EMP003": Employee(
        employee_id="EMP003",
        name="Carol Stevens",
        role="HR Specialist",
        department=Department.HR,
        clearance_level=AssetClassification.CONFIDENTIAL,
        allowed_departments=[Department.HR, Department.EXECUTIVE],
    ),
    "EMP004": Employee(
        employee_id="EMP004",
        name="David Kim",
        role="Security Analyst",
        department=Department.IT_SECURITY,
        clearance_level=AssetClassification.TOP_SECRET,
        allowed_departments=[
            Department.IT_SECURITY,
            Department.ENGINEERING,
            Department.OPERATIONS,
            Department.EXECUTIVE,
            Department.FINANCE,
            Department.HR,
            Department.LEGAL,
            Department.MARKETING,
        ],
    ),
    "EMP005": Employee(
        employee_id="EMP005",
        name="Eve Larsson",
        role="Marketing Coordinator",
        department=Department.MARKETING,
        clearance_level=AssetClassification.PUBLIC,
        allowed_departments=[Department.MARKETING],
    ),
    "EMP006": Employee(
        employee_id="EMP006",
        name="Frank Dillon",
        role="Legal Counsel",
        department=Department.LEGAL,
        clearance_level=AssetClassification.RESTRICTED,
        allowed_departments=[Department.LEGAL, Department.HR, Department.EXECUTIVE],
    ),
    "EMP007": Employee(
        employee_id="EMP007",
        name="Grace Park",
        role="Chief Executive Officer",
        department=Department.EXECUTIVE,
        clearance_level=AssetClassification.TOP_SECRET,
        allowed_departments=list(Department),
    ),
    "EMP008": Employee(
        employee_id="EMP008",
        name="Henry Voss",
        role="DevOps Engineer",
        department=Department.OPERATIONS,
        clearance_level=AssetClassification.CONFIDENTIAL,
        allowed_departments=[Department.OPERATIONS, Department.ENGINEERING],
    ),
    "CON001": Employee(
        employee_id="CON001",
        name="Ivan Petrov",
        role="External Contractor",
        department=Department.ENGINEERING,
        clearance_level=AssetClassification.PUBLIC,
        allowed_departments=[Department.ENGINEERING],
        is_contractor=True,
    ),
    "CON002": Employee(
        employee_id="CON002",
        name="Julia Mercer",
        role="IT Support Contractor",
        department=Department.IT_SECURITY,
        clearance_level=AssetClassification.PUBLIC,
        allowed_departments=[Department.OPERATIONS],
        is_contractor=True,
    ),
}

# ── Fictional Assets ─────────────────────────────────────────────────────────

ASSETS: Dict[str, Asset] = {
    "ASSET-ENG-001": Asset(
        asset_id="ASSET-ENG-001",
        name="Source Code Repository – CoreEngine",
        description="Main product source code repository",
        classification=AssetClassification.CONFIDENTIAL,
        owning_department=Department.ENGINEERING,
        tags=["code", "engineering", "product"],
    ),
    "ASSET-ENG-002": Asset(
        asset_id="ASSET-ENG-002",
        name="API Architecture Blueprints",
        description="System architecture diagrams and API specifications",
        classification=AssetClassification.RESTRICTED,
        owning_department=Department.ENGINEERING,
        tags=["architecture", "engineering", "design"],
    ),
    "ASSET-FIN-001": Asset(
        asset_id="ASSET-FIN-001",
        name="Q3 Financial Projections",
        description="Quarterly earnings forecasts and budget allocations",
        classification=AssetClassification.RESTRICTED,
        owning_department=Department.FINANCE,
        tags=["finance", "projections", "budget"],
    ),
    "ASSET-FIN-002": Asset(
        asset_id="ASSET-FIN-002",
        name="Annual Audit Report – FY2025",
        description="Completed internal and external audit findings",
        classification=AssetClassification.CONFIDENTIAL,
        owning_department=Department.FINANCE,
        tags=["finance", "audit", "compliance"],
    ),
    "ASSET-HR-001": Asset(
        asset_id="ASSET-HR-001",
        name="Employee Salary Database",
        description="Salary, bonus, and compensation records for all staff",
        classification=AssetClassification.TOP_SECRET,
        owning_department=Department.HR,
        tags=["hr", "salaries", "compensation", "pii"],
    ),
    "ASSET-HR-002": Asset(
        asset_id="ASSET-HR-002",
        name="Performance Review Records",
        description="Annual and mid-year performance evaluations",
        classification=AssetClassification.RESTRICTED,
        owning_department=Department.HR,
        tags=["hr", "performance", "pii"],
    ),
    "ASSET-LEG-001": Asset(
        asset_id="ASSET-LEG-001",
        name="Pending Litigation Files",
        description="Documents related to ongoing legal proceedings",
        classification=AssetClassification.TOP_SECRET,
        owning_department=Department.LEGAL,
        tags=["legal", "litigation", "confidential"],
    ),
    "ASSET-MKT-001": Asset(
        asset_id="ASSET-MKT-001",
        name="Marketing Campaign Briefs",
        description="Current and upcoming campaign strategies and assets",
        classification=AssetClassification.PUBLIC,
        owning_department=Department.MARKETING,
        tags=["marketing", "campaigns", "public"],
    ),
    "ASSET-MKT-002": Asset(
        asset_id="ASSET-MKT-002",
        name="Customer Persona Research",
        description="Market research and target customer analytics",
        classification=AssetClassification.CONFIDENTIAL,
        owning_department=Department.MARKETING,
        tags=["marketing", "research", "customer"],
    ),
    "ASSET-SEC-001": Asset(
        asset_id="ASSET-SEC-001",
        name="Security Policy Handbook",
        description="Corporate security policies, procedures, and guidelines",
        classification=AssetClassification.CONFIDENTIAL,
        owning_department=Department.IT_SECURITY,
        tags=["security", "policy", "compliance"],
    ),
    "ASSET-SEC-002": Asset(
        asset_id="ASSET-SEC-002",
        name="Vulnerability Assessment Reports",
        description="Internal penetration testing and vulnerability scan results",
        classification=AssetClassification.TOP_SECRET,
        owning_department=Department.IT_SECURITY,
        tags=["security", "vulnerabilities", "pentest"],
    ),
    "ASSET-EXE-001": Asset(
        asset_id="ASSET-EXE-001",
        name="Board Meeting Minutes",
        description="Confidential minutes from executive board meetings",
        classification=AssetClassification.TOP_SECRET,
        owning_department=Department.EXECUTIVE,
        tags=["executive", "board", "strategy"],
    ),
    "ASSET-OPS-001": Asset(
        asset_id="ASSET-OPS-001",
        name="Deployment Runbooks",
        description="Step-by-step operational deployment procedures",
        classification=AssetClassification.CONFIDENTIAL,
        owning_department=Department.OPERATIONS,
        tags=["operations", "deployment", "runbook"],
    ),
}


def get_employee(employee_id: str) -> Employee | None:
    return EMPLOYEES.get(employee_id)


def get_asset(asset_id: str) -> Asset | None:
    return ASSETS.get(asset_id)


def get_all_employees() -> List[Employee]:
    return list(EMPLOYEES.values())


def get_all_assets() -> List[Asset]:
    return list(ASSETS.values())


def reset_restrictions() -> None:
    """Reset all employee restriction flags (simulation reset)."""
    for emp in EMPLOYEES.values():
        emp.is_restricted = False


def reset_company_state() -> None:
    """Alias for reset_restrictions for simulation orchestrator."""
    reset_restrictions()
