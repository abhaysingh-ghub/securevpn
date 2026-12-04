from fastapi import FastAPI

from app.api.v1.router import api_router


app = FastAPI(

    title="ZerohackVPN API",

    version="0.1.0",

    docs_url=None,

    redoc_url=None,

    openapi_url=None
)


app.include_router(
    api_router,
    prefix="/api/v1"
)
