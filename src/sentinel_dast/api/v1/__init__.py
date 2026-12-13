"""
API v1 routes.
"""

import structlog
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_dast.api.dependencies import require_permission
from sentinel_dast.api.schemas import (
    LoginRequest,
    PaginationParams,
    RegisterRequest,
    ScanRequest,
    ScanResponse,
    StatsResponse,
    TokenResponse,
    UserResponse,
    VulnerabilityResponse,
)
from sentinel_dast.core.config import Config
from sentinel_dast.core.database import ScanJob, UserModel, Vulnerability, get_db, get_db_manager
from sentinel_dast.core.exceptions import LicenseError
from sentinel_dast.core.scanner_engine import ScannerEngine
from sentinel_dast.core.security import (
    ROLE_PERMISSIONS,
    AuthenticationManager,
    Permission,
    Role,
    User,
    get_license_manager,
)
from sentinel_dast.core.security.secrets import get_secrets_manager
from sentinel_dast.plugins.manager import PluginManager

logger = structlog.get_logger()

# Plugin manager singleton
_plugin_manager: PluginManager = None


def get_plugin_manager() -> PluginManager:
    global _plugin_manager
    if _plugin_manager is None:
        _plugin_manager = PluginManager()
    return _plugin_manager


router = APIRouter()


# Auth routes
@router.post("/auth/login", response_model=TokenResponse, tags=["Authentication"])
async def login(credentials: LoginRequest, db: AsyncSession = Depends(get_db)):
    """
    Authenticate user and return JWT token.

    Args:
        credentials: User login credentials (username and password)
        db: Database session

    Returns:
        TokenResponse: JWT access token with expiration time

    Raises:
        HTTPException: 401 if credentials are invalid
    """
    # Get user from database
    result = await db.execute(select(UserModel).where(UserModel.username == credentials.username))
    user_model = result.scalar_one_or_none()

    if user_model is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    # Verify password
    secrets = get_secrets_manager()
    secret_key = await secrets.get_secret_key()
    auth_manager = AuthenticationManager(secret_key)

    if not auth_manager.verify_password(credentials.password, user_model.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    # Create user object
    user = User(
        id=user_model.id,
        username=user_model.username,
        email=user_model.email,
        role=Role(user_model.role),
        is_active=user_model.is_active,
        created_at=user_model.created_at,
    )

    # Generate token
    token = auth_manager.create_access_token(user)

    logger.info("User logged in", username=user.username)

    return token


@router.post("/auth/register", response_model=UserResponse, tags=["Authentication"])
async def register(user_data: RegisterRequest, db: AsyncSession = Depends(get_db)):
    """
    Register a new user account.

    Args:
        user_data: User registration data (username, email, password, role)
        db: Database session

    Returns:
        UserResponse: Created user information

    Raises:
        HTTPException: 400 if username or email already exists
    """
    # Check if user exists
    result = await db.execute(
        select(UserModel).where((UserModel.username == user_data.username) | (UserModel.email == user_data.email))
    )
    existing_user = result.scalar_one_or_none()

    if existing_user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Username or email already exists")

    # Hash password
    secrets = get_secrets_manager()
    secret_key = await secrets.get_secret_key()
    auth_manager = AuthenticationManager(secret_key)
    hashed_password = auth_manager.get_password_hash(user_data.password)

    # Self-registration always gets the lowest-privilege role; elevating a
    # user is admin-only and must never be selectable by the registrant.
    safe_role = "viewer"

    # Create user
    new_user = UserModel(
        username=user_data.username,
        email=user_data.email,
        hashed_password=hashed_password,
        role=safe_role,
    )

    db.add(new_user)
    await db.commit()
    await db.refresh(new_user)

    logger.info("New user registered", username=new_user.username)

    return new_user


# Background scan execution
async def run_scan_background(scan_id: str, target_url: str, modules: list):
    """Execute vulnerability scan in background."""
    try:
        config = Config()
        engine = ScannerEngine(config)
        results = await engine.scan_target(target_url, modules)

        # Update scan job status in database
        db_manager = get_db_manager()
        async with db_manager.session() as session:
            result = await session.execute(select(ScanJob).where(ScanJob.id == scan_id))
            scan = result.scalar_one_or_none()
            if scan:
                scan.status = "completed"
                # Store vulnerabilities
                for r in results:
                    for vuln in r.vulnerabilities:
                        vuln_record = Vulnerability(
                            scan_job_id=scan_id,
                            title=vuln.get("title", "Unknown"),
                            description=vuln.get("description", ""),
                            severity=vuln.get("severity", "info"),
                            type=vuln.get("type", "unknown"),
                            module_name=r.module_name,
                            evidence=vuln.get("evidence", {}),
                            cwe_id=vuln.get("cwe_id"),
                            remediation=vuln.get("remediation"),
                        )
                        session.add(vuln_record)
                await session.commit()

        logger.info(
            "Background scan completed",
            scan_id=scan_id,
            modules_run=len(results),
            vulns_found=sum(len(r.vulnerabilities) for r in results),
        )

    except Exception as e:
        logger.error(f"Background scan failed: {e}", scan_id=scan_id)
        try:
            db_manager = get_db_manager()
            async with db_manager.session() as session:
                result = await session.execute(select(ScanJob).where(ScanJob.id == scan_id))
                scan = result.scalar_one_or_none()
                if scan:
                    scan.status = "failed"
                    scan.error_message = str(e)
                    await session.commit()
        except Exception as db_error:
            logger.error(f"Failed to update scan status: {db_error}")


# Scan routes
@router.post("/scans", response_model=ScanResponse, status_code=status.HTTP_201_CREATED, tags=["Scans"])
async def create_scan(
    scan_request: ScanRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    _role: Role = Depends(require_permission(Permission.SCAN_CREATE)),
):
    """
    Create and start a new vulnerability scan job.

    Args:
        scan_request: Scan configuration (target URL, modules, options)
        request: HTTP request context
        background_tasks: FastAPI background tasks
        db: Database session

    Returns:
        ScanResponse: Created scan job information

    Note:
        The scan executes asynchronously in the background.
        Use GET /scans/{scan_id} to check status and results.
    """
    user_id = request.state.user_id

    # Enforce offensive licensing before scheduling active attack modules
    try:
        get_license_manager().require_offensive_license(scan_request.modules, target_url=str(scan_request.target_url))
    except LicenseError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=exc.message) from exc

    # Create scan job
    scan_job = ScanJob(
        target_url=str(scan_request.target_url),
        modules=scan_request.modules,
        user_id=user_id,
        status="running",
    )

    db.add(scan_job)
    await db.commit()
    await db.refresh(scan_job)

    # Trigger scan execution in background via FastAPI's BackgroundTasks
    # (avoids fire-and-forget asyncio.create_task with no lifecycle management)
    background_tasks.add_task(run_scan_background, str(scan_job.id), str(scan_request.target_url), scan_request.modules)

    logger.info("Scan created and started", scan_id=scan_job.id, target=scan_job.target_url)

    return scan_job


@router.get("/scans", response_model=list[ScanResponse], tags=["Scans"])
async def list_scans(
    request: Request,
    pagination: PaginationParams = Depends(),
    db: AsyncSession = Depends(get_db),
    _role: Role = Depends(require_permission(Permission.SCAN_READ)),
):
    """
    List all scan jobs for the authenticated user.

    Args:
        request: HTTP request context
        pagination: Pagination parameters (page, page_size)
        db: Database session

    Returns:
        List[ScanResponse]: List of scan jobs ordered by creation date (newest first)
    """
    user_id = request.state.user_id

    offset = (pagination.page - 1) * pagination.page_size

    result = await db.execute(
        select(ScanJob)
        .where(ScanJob.user_id == user_id)
        .offset(offset)
        .limit(pagination.page_size)
        .order_by(ScanJob.created_at.desc())
    )
    scans = result.scalars().all()

    return scans


@router.get("/scans/{scan_id}", response_model=ScanResponse, tags=["Scans"])
async def get_scan(
    scan_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    _role: Role = Depends(require_permission(Permission.SCAN_READ)),
):
    """
    Get detailed information about a specific scan.

    Args:
        scan_id: Unique scan identifier
        request: HTTP request context
        db: Database session

    Returns:
        ScanResponse: Scan job details including status and metadata

    Raises:
        HTTPException: 404 if scan not found or user doesn't have access
    """
    user_id = request.state.user_id

    result = await db.execute(select(ScanJob).where((ScanJob.id == scan_id) & (ScanJob.user_id == user_id)))
    scan = result.scalar_one_or_none()

    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    return scan


@router.get("/scans/{scan_id}/vulnerabilities", response_model=list[VulnerabilityResponse], tags=["Scans"])
async def get_scan_vulnerabilities(
    scan_id: str,
    request: Request,
    severity: str = None,
    db: AsyncSession = Depends(get_db),
    _role: Role = Depends(require_permission(Permission.SCAN_READ)),
):
    """
    Get all vulnerabilities found in a specific scan.

    Args:
        scan_id: Unique scan identifier
        request: HTTP request context
        severity: Optional filter by severity (critical, high, medium, low, info)
        db: Database session

    Returns:
        List[VulnerabilityResponse]: List of vulnerabilities with details

    Raises:
        HTTPException: 404 if scan not found or user doesn't have access
    """
    user_id = request.state.user_id

    # Verify scan ownership
    scan_result = await db.execute(select(ScanJob).where((ScanJob.id == scan_id) & (ScanJob.user_id == user_id)))
    scan = scan_result.scalar_one_or_none()

    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    # Build query
    query = select(Vulnerability).where(Vulnerability.scan_job_id == scan_id)

    if severity:
        query = query.where(Vulnerability.severity == severity)

    result = await db.execute(query)
    vulnerabilities = result.scalars().all()

    return vulnerabilities


# Stats route
@router.get("/stats", response_model=StatsResponse, tags=["System"])
async def get_stats(
    request: Request,
    db: AsyncSession = Depends(get_db),
    role: Role = Depends(require_permission(Permission.SCAN_READ)),
):
    """
    Scan, vulnerability and plugin statistics.

    Admins (``user:manage``) see system-wide totals and the user count. Every
    other role sees totals for its own scans only, and ``users_count`` is null,
    so one tenant cannot size another's activity.
    """
    is_admin = Permission.USER_MANAGE in ROLE_PERMISSIONS.get(role, [])
    user_id = getattr(request.state, "user_id", None)

    scan_filter = [] if is_admin else [ScanJob.user_id == user_id]

    total_scans = (await db.execute(select(func.count(ScanJob.id)).where(*scan_filter))).scalar() or 0
    active_scans = (
        await db.execute(select(func.count(ScanJob.id)).where(ScanJob.status == "running", *scan_filter))
    ).scalar() or 0

    vuln_query = select(func.count(Vulnerability.id))
    if not is_admin:
        vuln_query = vuln_query.join(ScanJob, Vulnerability.scan_job_id == ScanJob.id).where(*scan_filter)
    total_vulnerabilities = (await db.execute(vuln_query)).scalar() or 0

    users_count = (await db.execute(select(func.count(UserModel.id)))).scalar() if is_admin else None

    plugin_manager = get_plugin_manager()
    plugins_count = len(plugin_manager.plugins)

    return StatsResponse(
        total_scans=total_scans,
        active_scans=active_scans,
        total_vulnerabilities=total_vulnerabilities,
        users_count=users_count,
        plugins_loaded=plugins_count,
    )


# ── User management (admin only) ────────────────────────────────────
class RoleUpdateRequest(BaseModel):
    role: str


@router.get("/users", response_model=list[UserResponse], tags=["Users"])
async def list_users(
    request: Request,
    db: AsyncSession = Depends(get_db),
    _role: Role = Depends(require_permission(Permission.USER_MANAGE)),
):
    """List all users. Requires the user:manage permission (admin)."""
    result = await db.execute(select(UserModel).order_by(UserModel.created_at.desc()))
    return result.scalars().all()


@router.patch("/users/{user_id}/role", response_model=UserResponse, tags=["Users"])
async def update_user_role(
    user_id: str,
    body: RoleUpdateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    _role: Role = Depends(require_permission(Permission.USER_MANAGE)),
):
    """Change a user's global role. Requires the user:manage permission (admin)."""
    try:
        new_role = Role(body.role)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid role. Valid roles: {[r.value for r in Role]}",
        ) from exc

    result = await db.execute(select(UserModel).where(UserModel.id == user_id))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    # Lockout guard: never demote the last remaining admin.
    if user.role == "admin" and new_role != Role.ADMIN:
        admin_count = await db.execute(select(func.count(UserModel.id)).where(UserModel.role == "admin"))
        if (admin_count.scalar() or 0) <= 1:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Cannot remove the last admin.")

    user.role = new_role.value
    await db.commit()
    await db.refresh(user)
    logger.info("User role updated", user_id=user_id, new_role=new_role.value)
    return user


# ── Red Team API routers ──────────────────────────────────
from sentinel_dast.api.v1.campaigns import router as campaigns_router
from sentinel_dast.api.v1.oob import router as oob_router
from sentinel_dast.api.v1.payloads import router as payloads_router
from sentinel_dast.api.v1.threats import router as threats_router

router.include_router(campaigns_router)
router.include_router(payloads_router)
router.include_router(oob_router)
router.include_router(threats_router)

# ── Blue Team API routers ─────────────────────────────────
from sentinel_dast.api.v1.blueteam import router as blueteam_router

router.include_router(blueteam_router)
