"""Cooperate with the serial Controller across desired-state changes."""
LOCK_KEY = 525204


def lock_lifecycle(cursor, conflict_type):
    cursor.execute("SELECT pg_try_advisory_xact_lock(%s) AS acquired", (LOCK_KEY,))
    if not cursor.fetchone()["acquired"]:
        raise conflict_type("VPN lifecycle busy; retry after the current operation")
