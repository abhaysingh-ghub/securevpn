import psycopg
from psycopg.rows import dict_row

from app.core.config import settings


def get_connection():

    return psycopg.connect(

        host=settings.db_host,

        port=settings.db_port,

        dbname=settings.db_name,

        user=settings.db_user,

        password=settings.db_password,

        connect_timeout=5,

        row_factory=dict_row
    )


def database_health():

    with get_connection() as connection:

        with connection.cursor() as cursor:

            cursor.execute(
                """
                SELECT
                    current_user,
                    current_schema(),
                    current_database()
                """
            )

            return cursor.fetchone()
