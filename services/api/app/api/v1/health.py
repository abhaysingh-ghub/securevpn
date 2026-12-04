from fastapi import APIRouter, HTTPException

from app.db import database_health


router = APIRouter(
    prefix="/health",
    tags=["Health"]
)


@router.get("/live")
def liveness():

    return {
        "status": "ok",
        "service": "zerohackvpn-api",
        "api_version": "v1"
    }


@router.get("/ready")
def readiness():

    try:

        db = database_health()

        return {

            "status": "ready",

            "service": "zerohackvpn-api",

            "database": {

                "connected": True,

                "user": db["current_user"],

                "schema": db["current_schema"],

                "database": db["current_database"]
            }
        }

    except Exception as exc:

        raise HTTPException(
            status_code=503,
            detail="Database unavailable"
        ) from exc
