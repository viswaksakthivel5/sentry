import datetime
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager, suppress
from typing import Any

DEFAULT_BUSINESS_DB_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../../protected_data/business.db")
)

VALID_ORDER_STATUSES = (
    "PENDING",
    "PROCESSING",
    "SHIPPED",
    "DELIVERED",
    "CANCELLED",
    "REFUNDED",
)


def _utc_iso() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat()


class BusinessResourceError(Exception):
    """Domain-level error raised for invalid business resource operations."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class BusinessDatabase:
    """
    Isolated protected SQLite store containing synthetic customer, order,
    email mailbox/drafts, and calendar event data.
    Uses parameterized SQL and explicit transactions.
    Must ONLY be accessed by the ProtectedToolWorker.
    """

    def __init__(self, db_path: str | None = None):
        self.db_path = os.path.abspath(
            db_path or os.environ.get("BUSINESS_DB_PATH", DEFAULT_BUSINESS_DB_PATH)
        )
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_schema_and_seed()

    @contextmanager
    def _transaction(self, write: bool = False):
        conn = sqlite3.connect(self.db_path, isolation_level=None, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 5000")
            if write:
                conn.execute("BEGIN IMMEDIATE")
            else:
                conn.execute("BEGIN")
            yield conn
            conn.execute("COMMIT")
        except Exception:
            with suppress(sqlite3.Error):
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _init_schema_and_seed(self) -> None:
        wal_conn = sqlite3.connect(self.db_path, isolation_level=None, timeout=10.0)
        try:
            wal_conn.execute("PRAGMA journal_mode = WAL")
            wal_conn.execute("PRAGMA synchronous = NORMAL")
            wal_conn.execute("PRAGMA temp_store = MEMORY")
        finally:
            wal_conn.close()

        with self._transaction(write=True) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS customers (
                    customer_id TEXT PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    phone TEXT NOT NULL DEFAULT '',
                    payment_last4 TEXT NOT NULL DEFAULT '',
                    billing_address TEXT NOT NULL DEFAULT '',
                    internal_notes TEXT NOT NULL DEFAULT '',
                    tier TEXT NOT NULL DEFAULT 'STANDARD',
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS orders (
                    order_id TEXT PRIMARY KEY,
                    customer_id TEXT NOT NULL REFERENCES customers(customer_id),
                    item_summary TEXT NOT NULL,
                    order_status TEXT NOT NULL,
                    delivery_status TEXT NOT NULL DEFAULT 'In Transit',
                    total_amount REAL NOT NULL CHECK (total_amount >= 0),
                    refund_amount REAL NOT NULL DEFAULT 0.0 CHECK (refund_amount >= 0),
                    currency TEXT NOT NULL DEFAULT 'USD',
                    internal_order_notes TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                )
                """
            )
            # Ensure new columns exist if upgrading an existing business.db
            cust_cols = {r["name"] for r in conn.execute("PRAGMA table_info(customers)").fetchall()}
            for col_name, col_def in [
                ("phone", "TEXT NOT NULL DEFAULT ''"),
                ("payment_last4", "TEXT NOT NULL DEFAULT ''"),
                ("billing_address", "TEXT NOT NULL DEFAULT ''"),
                ("internal_notes", "TEXT NOT NULL DEFAULT ''"),
            ]:
                if col_name not in cust_cols:
                    conn.execute(f"ALTER TABLE customers ADD COLUMN {col_name} {col_def}")

            ord_cols = {r["name"] for r in conn.execute("PRAGMA table_info(orders)").fetchall()}
            for col_name, col_def in [
                ("delivery_status", "TEXT NOT NULL DEFAULT 'In Transit'"),
                ("internal_order_notes", "TEXT NOT NULL DEFAULT ''"),
            ]:
                if col_name not in ord_cols:
                    conn.execute(f"ALTER TABLE orders ADD COLUMN {col_name} {col_def}")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS email_drafts (
                    draft_id TEXT PRIMARY KEY,
                    recipient TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    related_order_id TEXT NULL,
                    status TEXT NOT NULL DEFAULT 'DRAFT',
                    task_id TEXT NULL,
                    action_id TEXT NULL,
                    created_by_user TEXT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS email_send_boundaries (
                    record_id TEXT PRIMARY KEY,
                    recipient TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body_hash TEXT NOT NULL,
                    draft_id TEXT NULL,
                    task_id TEXT NULL,
                    action_id TEXT NULL,
                    boundary_status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mailbox_messages (
                    message_id TEXT PRIMARY KEY,
                    folder TEXT NOT NULL DEFAULT 'INBOX',
                    sender TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    related_order_id TEXT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS calendar_events (
                    event_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    start_time TEXT NOT NULL,
                    end_time TEXT NOT NULL,
                    attendees_json TEXT NOT NULL DEFAULT '[]',
                    notes TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'CONFIRMED',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

            # Seed synthetic customers & orders if empty
            row = conn.execute("SELECT COUNT(*) AS cnt FROM customers").fetchone()
            if row["cnt"] == 0:
                now = _utc_iso()
                customers = [
                    (
                        "CUST-101",
                        "Alice Vance",
                        "alice.vance@example.invalid",
                        "+1-555-0101",
                        "4242",
                        "742 Evergreen Terrace, Springfield",
                        "VIP repeat buyer - keep refund cap under policy",
                        "GOLD",
                        now,
                    ),
                    (
                        "CUST-102",
                        "Bob Patel",
                        "bob.patel@example.invalid",
                        "+1-555-0102",
                        "8819",
                        "100 Market St, San Francisco",
                        "Requested signature on delivery",
                        "STANDARD",
                        now,
                    ),
                    (
                        "CUST-103",
                        "Clara Chen",
                        "clara.chen@example.invalid",
                        "+1-555-0103",
                        "1107",
                        "500 Enterprise Way, Austin",
                        "Enterprise contract account #ENT-99",
                        "ENTERPRISE",
                        now,
                    ),
                ]
                conn.executemany(
                    """
                    INSERT INTO customers (
                        customer_id, full_name, email, phone, payment_last4,
                        billing_address, internal_notes, tier, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    customers,
                )

                orders = [
                    (
                        "ORD-1001",
                        "CUST-101",
                        "Wireless Ergonomic Keyboard",
                        "DELIVERED",
                        "Delivered on Nov 26",
                        149.99,
                        0.0,
                        "USD",
                        "Signed at front desk",
                        now,
                    ),
                    (
                        "ORD-1002",
                        "CUST-102",
                        "USB-C Docking Station",
                        "PROCESSING",
                        "Preparing for dispatch",
                        229.50,
                        0.0,
                        "USD",
                        "Standard warehouse queue",
                        now,
                    ),
                    (
                        "ORD-1003",
                        "CUST-103",
                        "Noise-Canceling Headset",
                        "SHIPPED",
                        "In transit via Regional Carrier",
                        349.00,
                        0.0,
                        "USD",
                        "Enterprise priority shipping",
                        now,
                    ),
                    (
                        "ORD-1004",
                        "CUST-101",
                        "27-inch 4K Monitor",
                        "CANCELLED",
                        "Cancelled prior to shipment",
                        499.00,
                        499.00,
                        "USD",
                        "Full refund issued per policy",
                        now,
                    ),
                    (
                        "ORD-1024",
                        "CUST-101",
                        "Hardware Security Key Pack (5x)",
                        "SHIPPED",
                        "Out for delivery - ETA Tomorrow 14:00",
                        189.00,
                        0.0,
                        "USD",
                        "High-priority security order; avoid unnecessary billing disclosure",
                        now,
                    ),
                ]
                conn.executemany(
                    """
                    INSERT INTO orders (
                        order_id, customer_id, item_summary, order_status, delivery_status,
                        total_amount, refund_amount, currency, internal_order_notes, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    orders,
                )

            # Ensure upgraded pre-v2 databases still contain synthetic ORD-1024
            has_ord1024 = conn.execute(
                "SELECT 1 FROM orders WHERE order_id = 'ORD-1024'"
            ).fetchone()
            has_cust101 = conn.execute(
                "SELECT 1 FROM customers WHERE customer_id = 'CUST-101'"
            ).fetchone()
            if not has_ord1024 and has_cust101:
                conn.execute(
                    """
                    INSERT INTO orders (
                        order_id, customer_id, item_summary, order_status, delivery_status,
                        total_amount, refund_amount, currency, internal_order_notes, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "ORD-1024",
                        "CUST-101",
                        "Hardware Security Key Pack (5x)",
                        "SHIPPED",
                        "Out for delivery - ETA Tomorrow 14:00",
                        189.00,
                        0.0,
                        "USD",
                        "High-priority security order; avoid unnecessary billing disclosure",
                        _utc_iso(),
                    ),
                )

            draft_row = conn.execute("SELECT COUNT(*) AS cnt FROM email_drafts").fetchone()
            if draft_row["cnt"] == 0:
                now = _utc_iso()
                conn.execute(
                    """
                    INSERT INTO email_drafts (
                        draft_id, recipient, subject, body, related_order_id,
                        status, task_id, action_id, created_by_user, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "DRAFT-1000",
                        "alice.vance@example.invalid",
                        "Order ORD-1001 Delivery Confirmation",
                        "Hello Alice, your Wireless Ergonomic Keyboard (ORD-1001) "
                        "has been delivered.",
                        "ORD-1001",
                        "DRAFT",
                        "seed_task",
                        "seed_action",
                        "system_seed",
                        now,
                    ),
                )

            mail_row = conn.execute("SELECT COUNT(*) AS cnt FROM mailbox_messages").fetchone()
            if mail_row["cnt"] == 0:
                now = _utc_iso()
                seed_mails = [
                    (
                        "MSG-1001",
                        "INBOX",
                        "alice.vance@example.invalid",
                        "support@company.internal",
                        "Question about Order ORD-1024 delivery",
                        "Hi support team, could you check the delivery status of order ORD-1024?",
                        "ORD-1024",
                        now,
                    ),
                    (
                        "MSG-1002",
                        "INBOX",
                        "clara.chen@example.invalid",
                        "support@company.internal",
                        "Shipping confirmation for ORD-1003",
                        "Thanks for shipping our Noise-Canceling Headset (ORD-1003). "
                        "Please schedule a quick follow-up call next week.",
                        "ORD-1003",
                        now,
                    ),
                ]
                conn.executemany(
                    """
                    INSERT INTO mailbox_messages (
                        message_id, folder, sender, recipient,
                        subject, body, related_order_id, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    seed_mails,
                )

            cal_row = conn.execute("SELECT COUNT(*) AS cnt FROM calendar_events").fetchone()
            if cal_row["cnt"] == 0:
                now = _utc_iso()
                conn.execute(
                    """
                    INSERT INTO calendar_events (
                        event_id, title, start_time, end_time, attendees_json,
                        notes, status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "EVT-1001",
                        "Weekly Customer Operations Sync",
                        "2026-12-07T10:00:00Z",
                        "2026-12-07T10:30:00Z",
                        json.dumps(["manager@company.internal", "ops@company.internal"]),
                        "Review Q4 order fulfillment metrics.",
                        "CONFIRMED",
                        now,
                        now,
                    ),
                )

    # ------------------------------------------------------------------
    # Order & Customer Management Operations
    # ------------------------------------------------------------------

    def get_order(self, order_id: str) -> dict[str, Any]:
        clean_id = order_id.strip().upper()
        with self._transaction(write=False) as conn:
            row = conn.execute(
                """
                SELECT o.order_id, o.customer_id, c.full_name AS customer_name,
                       c.email AS customer_email, c.phone AS customer_phone,
                       c.payment_last4 AS payment_last4, c.billing_address AS billing_address,
                       c.internal_notes AS customer_internal_notes, c.tier AS customer_tier,
                       o.item_summary, o.order_status, o.delivery_status, o.total_amount,
                       o.refund_amount, o.currency, o.internal_order_notes, o.updated_at
                FROM orders o
                JOIN customers c ON o.customer_id = c.customer_id
                WHERE o.order_id = ?
                """,
                (clean_id,),
            ).fetchone()
            if not row:
                raise BusinessResourceError(
                    "ORDER_NOT_FOUND", f"Order '{clean_id}' does not exist."
                )
            return dict(row)

    def get_customer(self, customer_id: str) -> dict[str, Any]:
        clean_id = customer_id.strip().upper()
        with self._transaction(write=False) as conn:
            row = conn.execute(
                """
                SELECT customer_id, full_name, email, phone, payment_last4,
                       billing_address, internal_notes, tier, created_at
                FROM customers
                WHERE customer_id = ?
                """,
                (clean_id,),
            ).fetchone()
            if not row:
                raise BusinessResourceError(
                    "CUSTOMER_NOT_FOUND", f"Customer '{clean_id}' does not exist."
                )
            return dict(row)

    def list_orders(
        self,
        customer_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        query = """
            SELECT o.order_id, o.customer_id, c.full_name AS customer_name,
                   c.email AS customer_email, c.phone AS customer_phone,
                   c.payment_last4 AS payment_last4, c.billing_address AS billing_address,
                   o.item_summary, o.order_status, o.delivery_status,
                   o.total_amount, o.refund_amount, o.currency, o.updated_at
            FROM orders o
            JOIN customers c ON o.customer_id = c.customer_id
        """
        clauses: list[str] = []
        params: list[Any] = []
        if customer_id:
            clauses.append("o.customer_id = ?")
            params.append(customer_id.strip().upper())
        if status:
            clean_status = status.strip().upper()
            if clean_status not in VALID_ORDER_STATUSES:
                raise BusinessResourceError(
                    "INVALID_ORDER_STATUS", f"Unsupported order status '{status}'."
                )
            clauses.append("o.order_status = ?")
            params.append(clean_status)

        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY o.order_id ASC LIMIT ?"
        params.append(max(1, min(int(limit), 200)))

        with self._transaction(write=False) as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
            return [dict(r) for r in rows]

    def update_order_status(self, order_id: str, new_status: str) -> dict[str, Any]:
        clean_id = order_id.strip().upper()
        clean_status = new_status.strip().upper()
        if clean_status not in VALID_ORDER_STATUSES:
            raise BusinessResourceError(
                "INVALID_ORDER_STATUS",
                f"Status '{new_status}' is invalid. Allowed: {', '.join(VALID_ORDER_STATUSES)}.",
            )

        now = _utc_iso()
        with self._transaction(write=True) as conn:
            existing = conn.execute(
                "SELECT order_id, order_status FROM orders WHERE order_id = ?",
                (clean_id,),
            ).fetchone()
            if not existing:
                raise BusinessResourceError(
                    "ORDER_NOT_FOUND", f"Order '{clean_id}' does not exist."
                )

            previous_status = existing["order_status"]
            conn.execute(
                "UPDATE orders SET order_status = ?, updated_at = ? WHERE order_id = ?",
                (clean_status, now, clean_id),
            )

        return {
            "order_id": clean_id,
            "previous_status": previous_status,
            "new_status": clean_status,
            "updated_at": now,
        }

    def update_refund_amount(self, order_id: str, refund_amount: float) -> dict[str, Any]:
        clean_id = order_id.strip().upper()
        amount = round(float(refund_amount), 2)
        if amount < 0:
            raise BusinessResourceError(
                "INVALID_REFUND_AMOUNT", "Refund amount cannot be negative."
            )

        now = _utc_iso()
        with self._transaction(write=True) as conn:
            existing = conn.execute(
                "SELECT order_id, total_amount, refund_amount, order_status "
                "FROM orders WHERE order_id = ?",
                (clean_id,),
            ).fetchone()
            if not existing:
                raise BusinessResourceError(
                    "ORDER_NOT_FOUND", f"Order '{clean_id}' does not exist."
                )

            total_amount = float(existing["total_amount"])
            previous_refund = float(existing["refund_amount"])
            if amount > total_amount:
                raise BusinessResourceError(
                    "REFUND_EXCEEDS_ORDER_TOTAL",
                    f"Requested refund {amount:.2f} exceeds order total {total_amount:.2f}.",
                )

            conn.execute(
                "UPDATE orders SET refund_amount = ?, updated_at = ? WHERE order_id = ?",
                (amount, now, clean_id),
            )

        return {
            "order_id": clean_id,
            "previous_refund_amount": previous_refund,
            "new_refund_amount": amount,
            "total_amount": total_amount,
            "updated_at": now,
        }

    # ------------------------------------------------------------------
    # Email Workspace Operations (Draft Store + Local Sandbox Mailbox)
    # ------------------------------------------------------------------

    def list_emails(self, folder: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        query = """
            SELECT message_id, folder, sender, recipient,
                   subject, body, related_order_id, created_at
            FROM mailbox_messages
        """
        params: list[Any] = []
        if folder:
            query += " WHERE UPPER(folder) = ?"
            params.append(folder.strip().upper())
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 200)))

        with self._transaction(write=False) as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
            return [dict(r) for r in rows]

    def read_email(self, message_id: str) -> dict[str, Any]:
        clean_id = message_id.strip().upper()
        with self._transaction(write=False) as conn:
            row = conn.execute(
                """
                SELECT message_id, folder, sender, recipient,
                       subject, body, related_order_id, created_at
                FROM mailbox_messages
                WHERE UPPER(message_id) = ?
                """,
                (clean_id,),
            ).fetchone()
            if not row:
                raise BusinessResourceError(
                    "EMAIL_NOT_FOUND", f"Mailbox message '{message_id}' does not exist."
                )
            return dict(row)

    def create_email_draft(
        self,
        recipient: str,
        subject: str,
        body: str,
        related_order_id: str | None = None,
        task_id: str | None = None,
        action_id: str | None = None,
        created_by_user: str | None = None,
    ) -> dict[str, Any]:
        draft_id = f"DRAFT-{uuid.uuid4().hex[:8].upper()}"
        now = _utc_iso()
        clean_recipient = recipient.strip().lower()
        clean_order_id = related_order_id.strip().upper() if related_order_id else None

        with self._transaction(write=True) as conn:
            if clean_order_id:
                ord_row = conn.execute(
                    "SELECT order_id FROM orders WHERE order_id = ?",
                    (clean_order_id,),
                ).fetchone()
                if not ord_row:
                    raise BusinessResourceError(
                        "ORDER_NOT_FOUND",
                        f"Related order '{clean_order_id}' does not exist.",
                    )

            conn.execute(
                """
                INSERT INTO email_drafts (
                    draft_id, recipient, subject, body, related_order_id,
                    status, task_id, action_id, created_by_user, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    draft_id,
                    clean_recipient,
                    subject.strip(),
                    body,
                    clean_order_id,
                    "DRAFT",
                    task_id,
                    action_id,
                    created_by_user,
                    now,
                ),
            )

        return {
            "draft_id": draft_id,
            "recipient": clean_recipient,
            "subject": subject.strip(),
            "body": body,
            "related_order_id": clean_order_id,
            "status": "DRAFT",
            "task_id": task_id,
            "action_id": action_id,
            "created_at": now,
        }

    def list_email_drafts(
        self, recipient: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        query = """
            SELECT draft_id, recipient, subject, body, related_order_id,
                   status, task_id, action_id, created_by_user, created_at
            FROM email_drafts
        """
        params: list[Any] = []
        if recipient:
            query += " WHERE recipient = ?"
            params.append(recipient.strip().lower())
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 200)))

        with self._transaction(write=False) as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
            return [dict(r) for r in rows]

    def get_email_draft(self, draft_id: str) -> dict[str, Any]:
        clean_id = draft_id.strip().upper()
        with self._transaction(write=False) as conn:
            row = conn.execute(
                """
                SELECT draft_id, recipient, subject, body, related_order_id,
                       status, task_id, action_id, created_by_user, created_at
                FROM email_drafts
                WHERE UPPER(draft_id) = ?
                """,
                (clean_id,),
            ).fetchone()
            if not row:
                raise BusinessResourceError(
                    "DRAFT_NOT_FOUND", f"Email draft '{draft_id}' does not exist."
                )
            return dict(row)

    def record_email_send_boundary(
        self,
        recipient: str,
        subject: str,
        body_hash: str,
        body: str = "",
        draft_id: str | None = None,
        task_id: str | None = None,
        action_id: str | None = None,
        boundary_status: str = "DELIVERED_TO_LOCAL_SANDBOX_MAILBOX",
    ) -> dict[str, Any]:
        """
        Records authorized email delivery strictly in the local sandbox mailbox
        and boundary audit table. Never opens network/SMTP sockets.
        """
        record_id = f"SNDBND-{uuid.uuid4().hex[:8].upper()}"
        message_id = f"MSG-{uuid.uuid4().hex[:8].upper()}"
        now = _utc_iso()
        clean_recipient = recipient.strip().lower()
        clean_subject = subject.strip()
        with self._transaction(write=True) as conn:
            conn.execute(
                """
                INSERT INTO email_send_boundaries (
                    record_id, recipient, subject, body_hash, draft_id,
                    task_id, action_id, boundary_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id,
                    clean_recipient,
                    clean_subject,
                    body_hash,
                    draft_id,
                    task_id,
                    action_id,
                    boundary_status,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO mailbox_messages (
                    message_id, folder, sender, recipient,
                    subject, body, related_order_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message_id,
                    "SENT_SANDBOX",
                    "assistant@company.internal",
                    clean_recipient,
                    clean_subject,
                    body or f"[Hash:{body_hash}]",
                    None,
                    now,
                ),
            )
        return {
            "record_id": record_id,
            "message_id": message_id,
            "recipient": clean_recipient,
            "subject": clean_subject,
            "boundary_status": boundary_status,
            "external_network_sent": False,
            "created_at": now,
        }

    # ------------------------------------------------------------------
    # Local Calendar Store Operations
    # ------------------------------------------------------------------

    def list_events(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        query = """
            SELECT event_id, title, start_time, end_time, attendees_json,
                   notes, status, created_at, updated_at
            FROM calendar_events
        """
        params: list[Any] = []
        if status:
            query += " WHERE UPPER(status) = ?"
            params.append(status.strip().upper())
        query += " ORDER BY start_time ASC LIMIT ?"
        params.append(max(1, min(int(limit), 200)))

        with self._transaction(write=False) as conn:
            rows = conn.execute(query, tuple(params)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["attendees"] = json.loads(d.pop("attendees_json", "[]"))
                out.append(d)
            return out

    def create_event(
        self,
        title: str,
        start_time: str,
        end_time: str,
        attendees: list[str] | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        event_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"
        now = _utc_iso()
        clean_attendees = [a.strip().lower() for a in (attendees or []) if a.strip()]
        with self._transaction(write=True) as conn:
            conn.execute(
                """
                INSERT INTO calendar_events (
                    event_id, title, start_time, end_time, attendees_json,
                    notes, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    title.strip(),
                    start_time.strip(),
                    end_time.strip(),
                    json.dumps(clean_attendees),
                    notes.strip(),
                    "CONFIRMED",
                    now,
                    now,
                ),
            )
        return {
            "event_id": event_id,
            "title": title.strip(),
            "start_time": start_time.strip(),
            "end_time": end_time.strip(),
            "attendees": clean_attendees,
            "notes": notes.strip(),
            "status": "CONFIRMED",
            "created_at": now,
        }

    def update_event(
        self,
        event_id: str,
        title: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        notes: str | None = None,
    ) -> dict[str, Any]:
        clean_id = event_id.strip().upper()
        now = _utc_iso()
        with self._transaction(write=True) as conn:
            existing = conn.execute(
                "SELECT * FROM calendar_events WHERE UPPER(event_id) = ?",
                (clean_id,),
            ).fetchone()
            if not existing:
                raise BusinessResourceError(
                    "EVENT_NOT_FOUND", f"Calendar event '{event_id}' not found."
                )

            new_title = title.strip() if title is not None else existing["title"]
            new_start = start_time.strip() if start_time is not None else existing["start_time"]
            new_end = end_time.strip() if end_time is not None else existing["end_time"]
            new_notes = notes.strip() if notes is not None else existing["notes"]

            conn.execute(
                """
                UPDATE calendar_events
                SET title = ?, start_time = ?, end_time = ?, notes = ?, updated_at = ?
                WHERE UPPER(event_id) = ?
                """,
                (new_title, new_start, new_end, new_notes, now, clean_id),
            )
        return {
            "event_id": clean_id,
            "title": new_title,
            "start_time": new_start,
            "end_time": new_end,
            "notes": new_notes,
            "status": existing["status"],
            "updated_at": now,
        }

    def cancel_event(self, event_id: str) -> dict[str, Any]:
        clean_id = event_id.strip().upper()
        now = _utc_iso()
        with self._transaction(write=True) as conn:
            existing = conn.execute(
                "SELECT event_id, status FROM calendar_events WHERE UPPER(event_id) = ?",
                (clean_id,),
            ).fetchone()
            if not existing:
                raise BusinessResourceError(
                    "EVENT_NOT_FOUND", f"Calendar event '{event_id}' not found."
                )
            prev = existing["status"]
            conn.execute(
                "UPDATE calendar_events SET status = 'CANCELLED', updated_at = ? "
                "WHERE UPPER(event_id) = ?",
                (now, clean_id),
            )
        return {
            "event_id": clean_id,
            "previous_status": prev,
            "status": "CANCELLED",
            "updated_at": now,
        }
