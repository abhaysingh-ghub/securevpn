from dataclasses import dataclass
from pathlib import Path
import os


@dataclass(frozen=True)
class Settings:
    app_name: str
    environment: str

    db_host: str
    db_port: int
    db_name: str
    db_user: str
    db_schema: str
    db_password: str

    max_bulk_users: int


def load_settings() -> Settings:

    password_file = os.getenv(
        "POSTGRES_PASSWORD_FILE",
        "/run/secrets/postgres_app_password"
    )

    db_password = Path(password_file).read_text().strip()

    if not db_password:
        raise RuntimeError("Database password secret is empty")

    max_bulk_users = int(
        os.getenv(
            "MAX_BULK_USERS",
            "3000"
        )
    )

    if max_bulk_users < 1:
        raise RuntimeError(
            "MAX_BULK_USERS must be greater than zero"
        )

    return Settings(

        app_name=os.getenv(
            "APP_NAME",
            "ZerohackVPN API"
        ),

        environment=os.getenv(
            "APP_ENV",
            "production"
        ),

        db_host=os.getenv(
            "DB_HOST",
            "zvpn-postgres"
        ),

        db_port=int(
            os.getenv("DB_PORT", "5432")
        ),

        db_name=os.getenv(
            "DB_NAME",
            "zerohackvpn"
        ),

        db_user=os.getenv(
            "DB_USER",
            "zvpn_app"
        ),

        db_schema=os.getenv(
            "DB_SCHEMA",
            "zvpn"
        ),

        db_password=db_password,

        max_bulk_users=max_bulk_users
    )


settings = load_settings()
