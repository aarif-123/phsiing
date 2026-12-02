"""Authentication and authorization for PhishGuard AI backend.
Verifies Supabase JWT tokens and enforces USER/ADMIN role-based access control.
"""
from __future__ import annotations

import logging
from typing import Optional

import httpx
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.app.supabase_client import supabase

logger = logging.getLogger("phishguard.auth")

security = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> Optional[dict]:
    """
    Verify the Supabase JWT token and return the user payload.
    Returns None if no credentials provided (for public endpoints).
    Raises HTTPException if token is invalid.
    """
    if credentials is None:
        return None

    token = credentials.credentials
    if not supabase.supabase_url:
        # Fallback: if Supabase not configured, reject all authenticated requests
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service not configured.",
        )

    # Verify token by calling Supabase's /auth/v1/user endpoint
    try:
        client = await supabase._get_client()
        resp = await client.get(
            f"{supabase.supabase_url}/auth/v1/user",
            headers={
                "Authorization": f"Bearer {token}",
                "apikey": supabase.service_role_key,
            },
        )
        if resp.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token.",
            )
        return resp.json()
    except httpx.HTTPStatusError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token.",
        )
    except Exception as exc:
        logger.error("Auth verification error: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service unavailable.",
        )


async def require_user(
    user: Optional[dict] = Depends(get_current_user),
) -> dict:
    """Require an authenticated user (USER or ADMIN)."""
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return user


async def require_admin(
    user: Optional[dict] = Depends(get_current_user),
) -> dict:
    """Require an authenticated ADMIN user."""
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    user_role = await get_user_role(user)
    if user_role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required.",
        )
    return user


async def get_user_profile(user: dict) -> Optional[dict]:
    """
    Fetch the user's profile row (including role) from the profiles table.
    Uses the service role key, so RLS is bypassed — the backend has already
    authenticated the user via require_user / require_admin.
    """
    try:
        profiles = await supabase.select(
            "profiles",
            columns="id,email,full_name,role,status,created_at",
            filters={"id": user.get("id", "")},
        )
        if profiles:
            return profiles[0]
        return None
    except Exception as exc:
        logger.error("Failed to fetch profile for user %s: %s", user.get("id"), exc)
        return None


async def get_user_role(user: dict) -> str:
    """Return the role ('USER' or 'ADMIN') from the profiles table."""
    profile = await get_user_profile(user)
    if profile and profile.get("role"):
        return profile["role"]
    return user.get("role", "USER")