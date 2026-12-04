import csv
import hashlib
import io
import ipaddress
import json
import re
from pathlib import Path

from app.db import get_connection
from app.core.config import settings


EXPECTED_HEADERS = [
    "S.No.",
    "Username",
    "IP Address",
    "Actual Username",
    "Email ID",
    "Remark",
]

CSV_TEMPLATE = (
    "S.No.,Username,IP Address,Actual Username,Email ID,Remark\r\n"
)

MAX_FILE_SIZE = 5 * 1024 * 1024
MAX_ROWS = settings.max_bulk_users

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class BulkValidationError(Exception):
    pass


def normalize_optional(value: str | None) -> str:
    value = (value or "").strip()
    return value if value else "NA"


def get_ipam_state(cursor):
    cursor.execute(
        """
        SELECT
            vpn_cidr::text AS vpn_cidr,
            host(server_ip) AS server_ip,
            host(first_assignable) AS first_assignable,
            host(last_assignable) AS last_assignable
        FROM zvpn.ip_pools
        WHERE pool_name = 'primary-wireguard-pool'
        LIMIT 1
        """
    )

    pool = cursor.fetchone()

    if not pool:
        raise RuntimeError("Primary WireGuard IP pool was not found")

    cursor.execute(
        """
        SELECT lower(username) AS username
        FROM zvpn.vpn_users
        WHERE deleted_at IS NULL
        """
    )

    existing_users = {
        row["username"]
        for row in cursor.fetchall()
    }

    cursor.execute(
        """
        SELECT host(ip_address) AS ip_address
        FROM zvpn.vpn_ip_allocations
        WHERE status = 'active'
        """
    )

    existing_ips = {
        row["ip_address"]
        for row in cursor.fetchall()
    }

    return pool, existing_users, existing_ips


def validate_csv_bytes(
    file_bytes: bytes,
    original_filename: str,
):
    if not original_filename.lower().endswith(".csv"):
        raise BulkValidationError("Only .csv files are accepted")

    if len(file_bytes) == 0:
        raise BulkValidationError("The uploaded CSV file is empty")

    if len(file_bytes) > MAX_FILE_SIZE:
        raise BulkValidationError(
            f"CSV file exceeds the maximum size of {MAX_FILE_SIZE} bytes"
        )

    try:
        text = file_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise BulkValidationError(
            "CSV must use UTF-8 encoding"
        ) from exc

    reader = csv.reader(io.StringIO(text))

    try:
        headers = next(reader)
    except StopIteration as exc:
        raise BulkValidationError(
            "CSV does not contain a header row"
        ) from exc

    headers = [h.strip() for h in headers]

    if headers != EXPECTED_HEADERS:
        raise BulkValidationError(
            "Invalid CSV headers or column order. "
            "Expected exactly: "
            + ",".join(EXPECTED_HEADERS)
        )

    raw_rows = []

    for csv_row_number, values in enumerate(reader, start=2):

        # Ignore completely blank trailing/empty rows.
        if not any(str(v).strip() for v in values):
            continue

        raw_rows.append((csv_row_number, values))

    if not raw_rows:
        raise BulkValidationError(
            "CSV does not contain any user rows"
        )

    if len(raw_rows) > MAX_ROWS:
        raise BulkValidationError(
            f"CSV contains {len(raw_rows)} rows. "
            f"Maximum allowed per import is {MAX_ROWS}."
        )

    file_sha256 = hashlib.sha256(file_bytes).hexdigest()

    validated_rows = []
    all_errors = []

    seen_serials = set()
    seen_usernames = set()
    seen_ips = set()

    with get_connection() as connection:
        with connection.cursor() as cursor:

            pool, existing_users, existing_ips = get_ipam_state(cursor)

            first_ip = ipaddress.ip_address(pool["first_assignable"])
            last_ip = ipaddress.ip_address(pool["last_assignable"])
            server_ip = ipaddress.ip_address(pool["server_ip"])

            for csv_row_number, values in raw_rows:

                row_errors = []

                if len(values) != len(EXPECTED_HEADERS):
                    row_errors.append(
                        f"Expected 6 columns but found {len(values)}"
                    )

                    all_errors.append(
                        {
                            "csv_row": csv_row_number,
                            "errors": row_errors,
                        }
                    )
                    continue

                serial_raw = values[0].strip()
                username = values[1].strip()
                ip_raw = values[2].strip()
                actual_username = values[3].strip()
                email_id = normalize_optional(values[4])
                remark = normalize_optional(values[5])

                # --------------------------------------------------
                # Mandatory fields
                # --------------------------------------------------

                if not serial_raw:
                    row_errors.append("S.No. is required")

                if not username:
                    row_errors.append("Username is required")

                if not ip_raw:
                    row_errors.append("IP Address is required")

                if not actual_username:
                    row_errors.append("Actual Username is required")

                # --------------------------------------------------
                # S.No.
                # --------------------------------------------------

                serial_no = None

                if serial_raw:
                    try:
                        serial_no = int(serial_raw)

                        if serial_no <= 0:
                            row_errors.append(
                                "S.No. must be a positive integer"
                            )

                        elif serial_no in seen_serials:
                            row_errors.append(
                                f"Duplicate S.No. {serial_no} in CSV"
                            )

                    except ValueError:
                        row_errors.append(
                            "S.No. must be a positive integer"
                        )

                # --------------------------------------------------
                # Username
                # --------------------------------------------------

                username_lower = username.lower()

                if username:
                    if not USERNAME_RE.fullmatch(username):
                        row_errors.append(
                            "Username may contain only letters, numbers, "
                            "dot, underscore and hyphen; maximum 64 characters"
                        )

                    if username_lower in seen_usernames:
                        row_errors.append(
                            f"Duplicate Username '{username}' in CSV"
                        )

                    if username_lower in existing_users:
                        row_errors.append(
                            f"Username '{username}' already exists"
                        )

                # --------------------------------------------------
                # Actual Username
                # --------------------------------------------------

                if len(actual_username) > 128:
                    row_errors.append(
                        "Actual Username exceeds 128 characters"
                    )

                # --------------------------------------------------
                # Email / Remark
                # --------------------------------------------------

                if len(email_id) > 254:
                    row_errors.append(
                        "Email ID exceeds 254 characters"
                    )

                # --------------------------------------------------
                # VPN IP
                # --------------------------------------------------

                parsed_ip = None

                if ip_raw:
                    try:
                        parsed_ip = ipaddress.ip_address(ip_raw)

                        if parsed_ip.version != 4:
                            row_errors.append(
                                "Only IPv4 VPN addresses are supported"
                            )

                        elif parsed_ip == server_ip:
                            row_errors.append(
                                f"IP Address {parsed_ip} is reserved "
                                "for the WireGuard server"
                            )

                        elif not (
                            first_ip <= parsed_ip <= last_ip
                        ):
                            row_errors.append(
                                f"IP Address {parsed_ip} is outside "
                                f"the assignable VPN range "
                                f"{first_ip} - {last_ip}"
                            )

                        elif str(parsed_ip) in seen_ips:
                            row_errors.append(
                                f"Duplicate IP Address "
                                f"{parsed_ip} in CSV"
                            )

                        elif str(parsed_ip) in existing_ips:
                            row_errors.append(
                                f"IP Address {parsed_ip} "
                                "is already allocated"
                            )

                    except ValueError:
                        row_errors.append(
                            f"Invalid IP Address '{ip_raw}'"
                        )

                # --------------------------------------------------
                # Track values already seen in this upload
                # --------------------------------------------------

                if serial_no is not None and serial_no > 0:
                    seen_serials.add(serial_no)

                if username:
                    seen_usernames.add(username_lower)

                if parsed_ip is not None:
                    seen_ips.add(str(parsed_ip))

                normalized_row = {
                    "csv_row": csv_row_number,
                    "serial_no": serial_no,
                    "username": username,
                    "ip_address": (
                        str(parsed_ip)
                        if parsed_ip is not None
                        else ip_raw
                    ),
                    "actual_username": actual_username,
                    "email_id": email_id,
                    "remark": remark,
                    "errors": row_errors,
                }

                validated_rows.append(normalized_row)

                if row_errors:
                    all_errors.append(
                        {
                            "csv_row": csv_row_number,
                            "username": username or None,
                            "errors": row_errors,
                        }
                    )

            error_row_numbers = {
                error["csv_row"]
                for error in all_errors
            }

            total_rows = len(raw_rows)
            error_rows = len(error_row_numbers)
            valid_rows = total_rows - error_rows

            status = (
                "validated"
                if error_rows == 0
                else "validation_failed"
            )

            failure_reason = (
                None
                if error_rows == 0
                else json.dumps(all_errors)
            )

            cursor.execute(
                """
                INSERT INTO zvpn.bulk_user_imports (
                    original_filename,
                    file_sha256,
                    total_rows,
                    valid_rows,
                    error_rows,
                    status,
                    validated_at,
                    failure_reason
                )
                VALUES (
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    %s,
                    now(),
                    %s
                )
                RETURNING id
                """,
                (
                    Path(original_filename).name[:255],
                    file_sha256,
                    total_rows,
                    valid_rows,
                    error_rows,
                    status,
                    failure_reason,
                ),
            )

            import_id = cursor.fetchone()["id"]

            # Store row records only if the entire batch is valid.
            # This preserves all-or-nothing validation behavior.
            if error_rows == 0:

                for row in validated_rows:

                    cursor.execute(
                        """
                        INSERT INTO zvpn.bulk_user_import_rows (
                            import_id,
                            csv_row_number,
                            serial_no,
                            username,
                            ip_address,
                            actual_username,
                            email_id,
                            remark,
                            validation_status
                        )
                        VALUES (
                            %s,
                            %s,
                            %s,
                            %s,
                            %s::inet,
                            %s,
                            %s,
                            %s,
                            'valid'
                        )
                        """,
                        (
                            import_id,
                            row["csv_row"],
                            row["serial_no"],
                            row["username"],
                            row["ip_address"],
                            row["actual_username"],
                            row["email_id"],
                            row["remark"],
                        ),
                    )

        connection.commit()

    return {
        "import_id": str(import_id),
        "status": status,
        "can_create": error_rows == 0,
        "filename": Path(original_filename).name,
        "file_sha256": file_sha256,
        "total_rows": total_rows,
        "valid_rows": valid_rows,
        "error_rows": error_rows,
        "rows": validated_rows,
        "errors": all_errors,
    }
