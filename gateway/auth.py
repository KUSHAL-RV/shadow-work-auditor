"""
API-key authentication middleware.
Resolves Bearer token → Employee record from the database.
"""

from fastapi import HTTPException, Security
from fastapi.security import APIKeyHeader
from sqlmodel import select

from vault.database import Employee, get_session

from datetime import datetime, timezone, timedelta
from gateway.config import settings

_header = APIKeyHeader(name="Authorization", auto_error=False)


async def get_current_employee(
    api_key: str = Security(_header),
) -> Employee:
    """Validate the API key and return the matching Employee."""
    if not api_key:
        raise HTTPException(status_code=401, detail="Missing Authorization header. Use 'Bearer <api-key>'.")

    key = api_key.removeprefix("Bearer ").strip()

    with get_session() as session:
        # 1. Try current key
        employee = session.exec(
            select(Employee).where(Employee.api_key == key)
        ).first()

        # 2. Try previous key if within grace period
        if not employee:
            employee = session.exec(
                select(Employee).where(Employee.previous_api_key == key)
            ).first()
            
            if employee:
                grace_limit = (employee.key_rotated_at or datetime.min.replace(tzinfo=timezone.utc)) + timedelta(hours=settings.KEY_ROTATION_GRACE_HOURS)
                if datetime.now(timezone.utc) > grace_limit:
                    raise HTTPException(status_code=401, detail="Previous API key has expired (grace period ended).")

        if not employee or not employee.is_active:
            raise HTTPException(status_code=401, detail="Invalid or deactivated API key.")

        # Detach from session so the object can be used safely after session closes
        session.expunge(employee)

    return employee
