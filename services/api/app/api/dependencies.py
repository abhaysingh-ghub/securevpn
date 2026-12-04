from fastapi import (
    HTTPException,
    Request,
)

from app.core.security import (
    secure_equal,
    token_hash,
)

from app.services.authentication import (
    InvalidSession,
    authenticate_session,
    audit_authorization_denial,
)


# ============================================================
# Cookie / Header Names
# ============================================================

SESSION_COOKIE_NAME = "zvpn_session"

CSRF_COOKIE_NAME = "zvpn_csrf"

CSRF_HEADER_NAME = "X-CSRF-Token"


# ============================================================
# Client IP Helper
# ============================================================

def _client_ip(
    request: Request,
):

    if request.client:

        return request.client.host

    return None


# ============================================================
# Current Authenticated Session
# ============================================================

def current_session(
    request: Request,
):

    raw_token = request.cookies.get(
        SESSION_COOKIE_NAME
    )

    try:

        return authenticate_session(
            raw_token
        )

    except InvalidSession as exc:

        raise HTTPException(
            status_code=401,
            detail="Authentication required",
        ) from exc


# ============================================================
# CSRF Validation
# ============================================================

def require_csrf(
    request: Request,
    session,
):

    header_token = request.headers.get(
        CSRF_HEADER_NAME
    )

    cookie_token = request.cookies.get(
        CSRF_COOKIE_NAME
    )

    # --------------------------------------------------------
    # Browser must provide both:
    #
    # 1. CSRF cookie
    # 2. X-CSRF-Token request header
    # --------------------------------------------------------

    if (
        not header_token
        or not cookie_token
    ):

        raise HTTPException(
            status_code=403,
            detail="CSRF validation failed",
        )

    # --------------------------------------------------------
    # Header and browser CSRF cookie must match.
    # --------------------------------------------------------

    if not secure_equal(
        header_token,
        cookie_token,
    ):

        raise HTTPException(
            status_code=403,
            detail="CSRF validation failed",
        )

    # --------------------------------------------------------
    # The token must also match the SHA-256 digest stored
    # server-side for this authenticated session.
    # --------------------------------------------------------

    supplied_hash = token_hash(
        header_token
    )

    if not secure_equal(
        supplied_hash.hex(),
        session.csrf_token_hash.hex(),
    ):

        raise HTTPException(
            status_code=403,
            detail="CSRF validation failed",
        )


# ============================================================
# Authenticated Session Dependency
# ============================================================
#
# Used when authorization depends on the target resource rather
# than one fixed route-level permission.
#
# This preserves:
#   - authentication
#   - mandatory password-change enforcement
#   - optional CSRF enforcement
#
# The service layer must perform the resource/action-specific
# authorization decision.
# ============================================================

def require_authenticated(
    *,
    csrf_protect: bool = False,
):

    def dependency(
        request: Request,
    ):

        session = current_session(
            request
        )

        if session.must_change_password:

            audit_authorization_denial(
                console_user_id=
                    session.console_user_id,

                permission_code=
                    "authenticated_session",

                source_ip=
                    _client_ip(
                        request
                    ),

                reason=
                    "password_change_required",
            )

            raise HTTPException(
                status_code=403,
                detail=
                    "Password change required",
            )

        if csrf_protect:

            try:

                require_csrf(
                    request,
                    session,
                )

            except HTTPException:

                audit_authorization_denial(
                    console_user_id=
                        session.console_user_id,

                    permission_code=
                        "authenticated_session",

                    source_ip=
                        _client_ip(
                            request
                        ),

                    reason=
                        "csrf_validation_failed",
                )

                raise

        return session

    return dependency



# ============================================================
# Permission-Based RBAC Dependency
# ============================================================

def require_permission(
    permission_code: str,
    *,
    csrf_protect: bool = False,
):

    def dependency(
        request: Request,
    ):

        # ----------------------------------------------------
        # 1. Authentication
        # ----------------------------------------------------

        session = current_session(
            request
        )

        # ----------------------------------------------------
        # 2. Mandatory Password Change
        #
        # Bootstrap users cannot access protected business
        # operations until their password has been changed.
        # ----------------------------------------------------

        if session.must_change_password:

            audit_authorization_denial(
                console_user_id=
                    session.console_user_id,
                permission_code=
                    permission_code,
                source_ip=
                    _client_ip(
                        request
                    ),
                reason=
                    "password_change_required",
            )

            raise HTTPException(
                status_code=403,
                detail=
                    "Password change required",
            )

        # ----------------------------------------------------
        # 3. Permission Enforcement
        #
        # Authorization is based entirely on permissions.
        # No role name is hardcoded here.
        # ----------------------------------------------------

        if (
            permission_code
            not in session.permissions
        ):

            audit_authorization_denial(
                console_user_id=
                    session.console_user_id,
                permission_code=
                    permission_code,
                source_ip=
                    _client_ip(
                        request
                    ),
                reason=
                    "permission_denied",
            )

            raise HTTPException(
                status_code=403,
                detail="Permission denied",
            )

        # ----------------------------------------------------
        # 4. CSRF Enforcement
        #
        # Enabled for state-changing or sensitive actions.
        # ----------------------------------------------------

        if csrf_protect:

            try:

                require_csrf(
                    request,
                    session,
                )

            except HTTPException:

                audit_authorization_denial(
                    console_user_id=
                        session.console_user_id,
                    permission_code=
                        permission_code,
                    source_ip=
                        _client_ip(
                            request
                        ),
                    reason=
                        "csrf_validation_failed",
                )

                raise

        return session

    return dependency
