from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Header,
    Request,
)
from pydantic import BaseModel, Field

from fastapi.responses import Response

from app.api.dependencies import (
    require_permission,
)

from app.services.credential_delivery import (
    CredentialDeliveryError,
    CredentialNotFound,
    CredentialUnavailable,
    consume_one_time_config,
)

from app.services.config_regeneration import (
    RegenerationConflict,
    RegenerationError,
    RegenerationNotFound,
    queue_config_regeneration,
)
from app.services.mail_transport import MailConfigurationError


router = APIRouter(
    prefix="/vpn-users",
    tags=["VPN User Configuration"],
)


class RegenerateAndMailRequest(BaseModel):
    recipient: str = Field(min_length=1, max_length=254)
    credential_version: int = Field(ge=0, strict=True)


@router.post('/{username}/config/regenerate-and-mail', status_code=202)
def regenerate_and_mail(
    username: str, payload: RegenerateAndMailRequest, request: Request,
    idempotency_key: UUID = Header(..., alias='Idempotency-Key'),
    session=Depends(require_permission('peer.regenerate_credentials', csrf_protect=True)),
    _mail_permission=Depends(require_permission('peer.download_config', csrf_protect=True)),
):
    try:
        return queue_config_regeneration(username, mail={
            'actor': session.console_user_id, 'request_id': idempotency_key,
            'recipient': payload.recipient, 'version': payload.credential_version,
            'source_ip': request.client.host if request.client else None,
        })
    except RegenerationNotFound as exc:
        raise HTTPException(404, str(exc)) from exc
    except RegenerationConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except MailConfigurationError as exc:
        raise HTTPException(503, 'Mail configuration or the registered email is unavailable or invalid') from exc


# ============================================================
# One-Time WireGuard Configuration Download
#
# Permission:
#     peer.download_config
#
# CSRF:
#     Required.
#
# This is considered a sensitive state-changing operation
# because consuming a one-time configuration permanently
# changes its delivery state.
# ============================================================

@router.post(
    "/{username}/config/download"
)
def download_vpn_configuration(

    username: str,

    _session=Depends(
        require_permission(
            "peer.download_config",
            csrf_protect=True,
        )
    ),

):

    try:

        result = (
            consume_one_time_config(
                username
            )
        )

    except CredentialNotFound as exc:

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    except CredentialUnavailable as exc:

        raise HTTPException(
            status_code=410,
            detail=str(exc),
        ) from exc

    except CredentialDeliveryError as exc:

        raise HTTPException(
            status_code=500,

            detail=(
                "VPN configuration "
                "delivery failed"
            ),
        ) from exc

    return Response(

        content=
            result[
                "content"
            ],

        media_type=
            "text/plain; charset=utf-8",

        headers={

            "Content-Disposition":
                (
                    'attachment; filename="'
                    + result["filename"]
                    + '"'
                ),

            "Cache-Control":
                (
                    "no-store, "
                    "no-cache, "
                    "must-revalidate, "
                    "private"
                ),

            "Pragma":
                "no-cache",

            "Expires":
                "0",

            "X-Content-Type-Options":
                "nosniff",
        },
    )


# ============================================================
# Regenerate WireGuard Client Configuration
#
# Permission:
#     peer.regenerate_credentials
#
# CSRF:
#     Required.
#
# Regeneration rotates WireGuard credentials and therefore
# requires explicit privileged authorization.
# ============================================================

@router.post(
    "/{username}/config/regenerate",
    status_code=202,
)
def regenerate_vpn_configuration(

    username: str,

    _session=Depends(
        require_permission(
            "peer.regenerate_credentials",
            csrf_protect=True,
        )
    ),

):

    try:

        return (
            queue_config_regeneration(
                username
            )
        )

    except RegenerationNotFound as exc:

        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc

    except RegenerationConflict as exc:

        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc

    except RegenerationError as exc:

        raise HTTPException(
            status_code=500,

            detail=(
                "VPN configuration "
                "regeneration request failed"
            ),
        ) from exc
