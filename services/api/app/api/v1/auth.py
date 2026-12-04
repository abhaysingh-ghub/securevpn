from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Response,
)

from pydantic import (
    BaseModel,
    Field,
)

from app.api.dependencies import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    current_session,
    require_csrf,
)

from app.services.authentication import (
    AuthenticationError,
    InvalidCredentials,
    PasswordPolicyError,
    change_password,
    login,
    logout,
)


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
)


class LoginRequest(BaseModel):
    username: str = Field(
        min_length=1,
        max_length=64,
    )

    password: str = Field(
        min_length=1,
        max_length=1024,
    )


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(
        min_length=1,
        max_length=1024,
    )

    new_password: str = Field(
        min_length=1,
        max_length=1024,
    )


def _client_ip(
    request: Request,
):

    if request.client:
        return request.client.host

    return None


@router.post("/login")
def login_console_user(
    body: LoginRequest,
    request: Request,
    response: Response,
):

    try:

        result = login(
            username=body.username,
            password=body.password,
            source_ip=_client_ip(
                request
            ),
            user_agent=request.headers.get(
                "user-agent"
            ),
        )

    except InvalidCredentials as exc:

        raise HTTPException(
            status_code=401,
            detail="Invalid username or password",
        ) from exc

    except AuthenticationError as exc:

        raise HTTPException(
            status_code=500,
            detail="Authentication failed",
        ) from exc

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=result["session_token"],
        max_age=12 * 60 * 60,
        path="/api/v1",
        secure=True,
        httponly=True,
        samesite="strict",
    )

    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=result["csrf_token"],
        max_age=12 * 60 * 60,
        path="/",
        secure=True,
        httponly=False,
        samesite="strict",
    )

    return {
        "authenticated": True,
        "user": result["user"],
    }


@router.get("/me")
def get_current_user(
    session=Depends(
        current_session
    ),
):

    return {
        "authenticated": True,

        "user": {
            "id":
                session.console_user_id,

            "username":
                session.username,

            "display_name":
                session.display_name,

            "email":
                session.email,

            "must_change_password":
                session.must_change_password,

            "roles":
                session.roles,

            "permissions":
                session.permissions,
        },
    }


@router.post("/logout")
def logout_console_user(
    request: Request,
    response: Response,
    session=Depends(
        current_session
    ),
):

    require_csrf(
        request,
        session,
    )

    logout(
        session_id=
            session.session_id,
        console_user_id=
            session.console_user_id,
        source_ip=_client_ip(
            request
        ),
    )

    response.delete_cookie(
        SESSION_COOKIE_NAME,
        path="/api/v1",
    )

    response.delete_cookie(
        CSRF_COOKIE_NAME,
        path="/",
    )

    return {
        "authenticated": False
    }


@router.post("/password/change")
def change_console_password(
    body: PasswordChangeRequest,
    request: Request,
    session=Depends(
        current_session
    ),
):

    require_csrf(
        request,
        session,
    )

    try:

        change_password(
            session_id=
                session.session_id,

            console_user_id=
                session.console_user_id,

            current_password=
                body.current_password,

            new_password=
                body.new_password,

            source_ip=_client_ip(
                request
            ),
        )

    except InvalidCredentials as exc:

        raise HTTPException(
            status_code=401,
            detail=str(exc),
        ) from exc

    except PasswordPolicyError as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    except AuthenticationError as exc:

        raise HTTPException(
            status_code=500,
            detail="Password change failed",
        ) from exc

    return {
        "status": "password_changed"
    }
