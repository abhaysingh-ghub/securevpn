from app.core.config import settings


def get_ui_capabilities(
    *,
    api_version: str,
):
    """
    Return frontend-safe ZeroHackVPN capability metadata.

    No credentials, secrets, private keys, database
    connection information, or internal job payloads
    are exposed here.
    """

    return {
        "product": "ZeroHackVPN",

        "api_version": api_version,

        "environment":
            settings.environment,

        "limits": {
            "max_bulk_users":
                settings.max_bulk_users,
        },

        "ui": {
            "timezone": "Asia/Kolkata",

            "timezone_label": "IST",

            "clock_tick_seconds": 1,

            "refresh": {
                "dashboard_seconds": 30,

                "active_operation_seconds": 5,

                "peer_runtime_seconds": 15,

                "supported_intervals_seconds": [
                    15,
                    30,
                    60,
                    120,
                    300,
                ],

                "manual_refresh_enabled": True,

                "auto_refresh_can_be_disabled": True,
            },

            "live_status": {
                "enabled": True,

                "states": [
                    "live",
                    "stale",
                    "offline",
                ],
            },
        },

        "features": {
            "bulk_import": True,

            "bulk_import_config_download":
                True,

            "selected_config_download":
                True,

            "selected_user_delete":
                True,

            "selected_user_disable":
                True,

            "selected_user_enable":
                True,

            "individual_config_download":
                True,

            "config_regeneration":
                True,

            "admin_rbac":
                True,
        },
    }
