"""Deterministic database schema versioning and incremental migration engine (MySQL/MariaDB & SQLite)."""

import argparse
import logging
import re
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from sqlalchemy import MetaData, Table, inspect, text
from sqlalchemy.engine import Connection, Engine, Inspector
from sqlalchemy.schema import CreateTable

from app.core.database import Base, engine
from app.models.domain import DistributionList, SchemaVersion, utcnow

logger = logging.getLogger(__name__)

TARGET_SCHEMA_VERSION: int = 19
BASELINE_V1_DESCRIPTION: str = "Baseline v1.0.0 schema"

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _validate_identifier(identifier: str) -> str:
    """Guard against SQL injection in dynamic DDL identifiers."""
    if not _IDENTIFIER_RE.match(identifier):
        raise ValueError(f"Unsafe SQL identifier: {identifier!r}")
    return identifier


def _quote_ident(conn: Connection, identifier: str) -> str:
    """Return dialect-appropriate quoted SQL identifier."""
    safe = _validate_identifier(identifier)
    if conn.dialect.name in {"mysql", "mariadb"}:
        return f"`{safe}`"
    return f'"{safe}"'


def table_exists(conn: Connection, table_name: str) -> bool:
    """Return True if table_name exists in the target database."""
    inspector = inspect(conn)
    return table_name in set(inspector.get_table_names())


def column_exists(conn: Connection, table_name: str, column_name: str) -> bool:
    """Return True if column_name exists on table_name."""
    inspector = inspect(conn)
    if table_name not in set(inspector.get_table_names()):
        return False
    columns = {col["name"] for col in inspector.get_columns(table_name)}
    return column_name in columns


def add_column(
    conn: Connection,
    table_name: str,
    column_name: str,
    mysql_definition: str,
    sqlite_definition: str | None = None,
) -> bool:
    """Idempotently add a column to table_name across MySQL/MariaDB and SQLite."""
    if not table_exists(conn, table_name):
        logger.warning("Table %s does not exist; skipping ADD COLUMN %s.", table_name, column_name)
        return False
    if column_exists(conn, table_name, column_name):
        logger.info("Column %s.%s already exists; skipping ADD COLUMN.", table_name, column_name)
        return False

    q_table = _quote_ident(conn, table_name)
    q_col = _quote_ident(conn, column_name)
    col_def = (
        mysql_definition
        if conn.dialect.name in {"mysql", "mariadb"}
        else (sqlite_definition or mysql_definition)
    )
    ddl = f"ALTER TABLE {q_table} ADD COLUMN {q_col} {col_def}"
    conn.execute(text(ddl))
    logger.info("Executed DDL: %s", ddl)
    return True


def modify_column(
    conn: Connection,
    table_name: str,
    column_name: str,
    mysql_definition: str,
    sqlite_definition: str | None = None,
) -> bool:
    """Modify an existing column definition on MySQL/MariaDB (with SQLite compatibility fallback)."""
    if not column_exists(conn, table_name, column_name):
        logger.warning(
            "Column %s.%s does not exist; skipping MODIFY COLUMN.", table_name, column_name
        )
        return False

    q_table = _quote_ident(conn, table_name)
    q_col = _quote_ident(conn, column_name)

    if conn.dialect.name in {"mysql", "mariadb"}:
        ddl = f"ALTER TABLE {q_table} MODIFY COLUMN {q_col} {mysql_definition}"
        conn.execute(text(ddl))
        logger.info("Executed DDL: %s", ddl)
        return True

    col_def = sqlite_definition or mysql_definition
    inspector = inspect(conn)
    existing_cols = inspector.get_columns(table_name)
    pk_cols = set(inspector.get_pk_constraint(table_name).get("constrained_columns") or [])

    temp_table = f"{table_name}__mig_tmp"
    q_temp = _quote_ident(conn, temp_table)

    col_defs_sql: list[str] = []
    col_names_quoted: list[str] = []
    for col in existing_cols:
        c_name = col["name"]
        qc = _quote_ident(conn, c_name)
        col_names_quoted.append(qc)
        if c_name == column_name:
            col_defs_sql.append(f"{qc} {col_def}")
        else:
            c_type = str(col["type"])
            nullable_sql = "" if col.get("nullable", True) else " NOT NULL"
            default_val = col.get("default")
            default_sql = f" DEFAULT {default_val}" if default_val is not None else ""
            pk_sql = " PRIMARY KEY" if c_name in pk_cols and len(pk_cols) == 1 else ""
            col_defs_sql.append(f"{qc} {c_type}{pk_sql}{nullable_sql}{default_sql}")

    if len(pk_cols) > 1:
        pk_list = ", ".join(_quote_ident(conn, pk) for pk in pk_cols)
        col_defs_sql.append(f"PRIMARY KEY ({pk_list})")

    cols_csv = ", ".join(col_names_quoted)
    conn.execute(text(f"CREATE TABLE {q_temp} ({', '.join(col_defs_sql)})"))
    conn.execute(text(f"INSERT INTO {q_temp} ({cols_csv}) SELECT {cols_csv} FROM {q_table}"))
    conn.execute(text(f"DROP TABLE {q_table}"))
    conn.execute(text(f"ALTER TABLE {q_temp} RENAME TO {q_table}"))
    logger.info("Rebuilt SQLite table %s to modify column %s.", table_name, column_name)
    return True


def drop_column(conn: Connection, table_name: str, column_name: str) -> bool:
    """Idempotently drop a column from table_name across MySQL/MariaDB and SQLite."""
    if not column_exists(conn, table_name, column_name):
        logger.info("Column %s.%s does not exist; skipping DROP COLUMN.", table_name, column_name)
        return False

    q_table = _quote_ident(conn, table_name)
    q_col = _quote_ident(conn, column_name)
    ddl = f"ALTER TABLE {q_table} DROP COLUMN {q_col}"
    conn.execute(text(ddl))
    logger.info("Executed DDL: %s", ddl)
    return True


@dataclass(frozen=True)
class MigrationRevision:
    """Represents a single reversible database schema migration step."""

    version: int
    description: str
    upgrade: Callable[[Connection, Inspector], None]
    downgrade: Callable[[Connection, Inspector], None]


def _upgrade_v1_to_v2(conn: Connection, inspector: Inspector) -> None:
    """Add site operational context description and random-language LLM evaluation policy."""
    _ = inspector
    add_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="context_description",
        mysql_definition="VARCHAR(2000) NOT NULL DEFAULT ''",
        sqlite_definition="VARCHAR(2000) NOT NULL DEFAULT ''",
    )
    add_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="evaluate_random_languages_with_llm",
        mysql_definition="TINYINT(1) NOT NULL DEFAULT 1",
        sqlite_definition="BOOLEAN NOT NULL DEFAULT 1",
    )


def _downgrade_v2_to_v1(conn: Connection, inspector: Inspector) -> None:
    """Drop v2 columns from monitored_sites and delete version 2 record from schema_versions."""
    _ = inspector
    drop_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="evaluate_random_languages_with_llm",
    )
    drop_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="context_description",
    )
    if table_exists(conn, "schema_versions"):
        conn.execute(text("DELETE FROM schema_versions WHERE version = :ver"), {"ver": 2})


def _upgrade_v2_to_v3(conn: Connection, inspector: Inspector) -> None:
    """Idempotently verify v2 columns, normalize NULL values, and realign MySQL/MariaDB definitions."""
    _ = inspector
    add_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="context_description",
        mysql_definition="VARCHAR(2000) NOT NULL DEFAULT ''",
        sqlite_definition="VARCHAR(2000) NOT NULL DEFAULT ''",
    )
    add_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="evaluate_random_languages_with_llm",
        mysql_definition="TINYINT(1) NOT NULL DEFAULT 1",
        sqlite_definition="BOOLEAN NOT NULL DEFAULT 1",
    )

    if table_exists(conn, "monitored_sites"):
        conn.execute(
            text("UPDATE monitored_sites SET context_description = '' WHERE context_description IS NULL")
        )
        conn.execute(
            text(
                "UPDATE monitored_sites SET evaluate_random_languages_with_llm = 1 "
                "WHERE evaluate_random_languages_with_llm IS NULL"
            )
        )

    if conn.dialect.name in {"mysql", "mariadb"}:
        modify_column(
            conn=conn,
            table_name="monitored_sites",
            column_name="context_description",
            mysql_definition="VARCHAR(2000) NOT NULL DEFAULT ''",
        )
        modify_column(
            conn=conn,
            table_name="monitored_sites",
            column_name="evaluate_random_languages_with_llm",
            mysql_definition="TINYINT(1) NOT NULL DEFAULT 1",
        )


def _downgrade_v3_to_v2(conn: Connection, inspector: Inspector) -> None:
    """Remove version 3 record from schema_versions, reverting tracked state to revision v2."""
    _ = inspector
    if table_exists(conn, "schema_versions"):
        conn.execute(text("DELETE FROM schema_versions WHERE version = :ver"), {"ver": 3})


def _upgrade_v3_to_v4(conn: Connection, inspector: Inspector) -> None:
    """Add static_language and random_languages_count to monitored_sites with defensive backfill."""
    _ = inspector
    add_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="static_language",
        mysql_definition="VARCHAR(16) NOT NULL DEFAULT 'en-US'",
        sqlite_definition="VARCHAR(16) NOT NULL DEFAULT 'en-US'",
    )
    add_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="random_languages_count",
        mysql_definition="INT NOT NULL DEFAULT 2",
        sqlite_definition="INTEGER NOT NULL DEFAULT 2",
    )

    if table_exists(conn, "monitored_sites"):
        conn.execute(
            text(
                "UPDATE monitored_sites SET static_language = 'en-US' "
                "WHERE static_language IS NULL OR TRIM(static_language) = ''"
            )
        )
        conn.execute(
            text(
                "UPDATE monitored_sites SET random_languages_count = 2 "
                "WHERE random_languages_count IS NULL OR random_languages_count < 0"
            )
        )


def _downgrade_v4_to_v3(conn: Connection, inspector: Inspector) -> None:
    """Drop v4 columns from monitored_sites and remove version 4 record from schema_versions."""
    _ = inspector
    drop_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="random_languages_count",
    )
    drop_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="static_language",
    )
    if table_exists(conn, "schema_versions"):
        conn.execute(text("DELETE FROM schema_versions WHERE version = :ver"), {"ver": 4})


def _upgrade_v4_to_v5(conn: Connection, inspector: Inspector) -> None:
    """Add the cooperative scan-cancellation flag and normalize existing rows."""
    _ = inspector
    add_column(
        conn=conn,
        table_name="scan_executions",
        column_name="cancel_requested",
        mysql_definition="TINYINT(1) NOT NULL DEFAULT 0",
        sqlite_definition="BOOLEAN NOT NULL DEFAULT 0",
    )
    if table_exists(conn, "scan_executions"):
        conn.execute(
            text(
                "UPDATE scan_executions SET cancel_requested = 0 "
                "WHERE cancel_requested IS NULL"
            )
        )


def _downgrade_v5_to_v4(conn: Connection, inspector: Inspector) -> None:
    """Drop the v5 cancellation flag and remove version 5 from schema_versions."""
    _ = inspector
    drop_column(
        conn=conn,
        table_name="scan_executions",
        column_name="cancel_requested",
    )
    if table_exists(conn, "schema_versions"):
        conn.execute(text("DELETE FROM schema_versions WHERE version = :ver"), {"ver": 5})


def _upgrade_v5_to_v6(conn: Connection, inspector: Inspector) -> None:
    """Add and backfill the fixed-page list for monitored sites."""
    _ = inspector
    add_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="fixed_pages",
        mysql_definition="JSON NULL",
        sqlite_definition="TEXT NOT NULL DEFAULT '[]'",
    )
    if table_exists(conn, "monitored_sites"):
        if conn.dialect.name in {"mysql", "mariadb"}:
            conn.execute(text("UPDATE monitored_sites SET fixed_pages = '[]' WHERE fixed_pages IS NULL"))
            modify_column(conn, "monitored_sites", "fixed_pages", "JSON NOT NULL")
        else:
            conn.execute(
                text(
                    "UPDATE monitored_sites SET fixed_pages = '[]' "
                    "WHERE fixed_pages IS NULL OR TRIM(fixed_pages) = ''"
                )
            )


def _downgrade_v6_to_v5(conn: Connection, inspector: Inspector) -> None:
    """Drop the fixed-page list and remove the v6 revision."""
    _ = inspector
    drop_column(conn, "monitored_sites", "fixed_pages")
    if table_exists(conn, "schema_versions"):
        conn.execute(text("DELETE FROM schema_versions WHERE version = :ver"), {"ver": 6})


def _upgrade_v6_to_v7(conn: Connection, inspector: Inspector) -> None:
    """Create distribution lists and associate monitored sites."""
    _ = inspector
    DistributionList.__table__.create(bind=conn, checkfirst=True)
    add_column(
        conn, "monitored_sites", "notification_list_id",
        "INT NULL", "INTEGER NULL REFERENCES distribution_lists(id) ON DELETE RESTRICT",
    )
    if table_exists(conn, "monitored_sites"):
        indexes = {idx["name"] for idx in inspect(conn).get_indexes("monitored_sites")}
        if "ix_monitored_sites_notification_list_id" not in indexes:
            conn.execute(text(
                "CREATE INDEX ix_monitored_sites_notification_list_id "
                "ON monitored_sites (notification_list_id)"
            ))
        if conn.dialect.name in {"mysql", "mariadb"}:
            fks = inspect(conn).get_foreign_keys("monitored_sites")
            if not any(
                fk["constrained_columns"] == ["notification_list_id"]
                and fk["referred_table"] == "distribution_lists"
                and fk["referred_columns"] == ["id"]
                for fk in fks
            ):
                conn.execute(text(
                    "ALTER TABLE `monitored_sites` ADD CONSTRAINT "
                    "`fk_monitored_sites_notification_list_id` FOREIGN KEY "
                    "(`notification_list_id`) REFERENCES `distribution_lists` (`id`) ON DELETE RESTRICT"
                ))


def _downgrade_v7_to_v6(conn: Connection, inspector: Inspector) -> None:
    """Remove site associations and distribution lists."""
    _ = inspector
    if table_exists(conn, "monitored_sites"):
        if conn.dialect.name in {"mysql", "mariadb"}:
            for fk in inspect(conn).get_foreign_keys("monitored_sites"):
                if "notification_list_id" in fk["constrained_columns"] and fk["name"]:
                    conn.execute(text(
                        f"ALTER TABLE `monitored_sites` DROP FOREIGN KEY {_quote_ident(conn, fk['name'])}"
                    ))
        indexes = {idx["name"] for idx in inspect(conn).get_indexes("monitored_sites")}
        if "ix_monitored_sites_notification_list_id" in indexes:
            if conn.dialect.name in {"mysql", "mariadb"}:
                conn.execute(text("DROP INDEX `ix_monitored_sites_notification_list_id` ON `monitored_sites`"))
            else:
                conn.execute(text('DROP INDEX "ix_monitored_sites_notification_list_id"'))
    if conn.dialect.name == "sqlite" and column_exists(conn, "monitored_sites", "notification_list_id"):
        columns = [
            col["name"] for col in inspect(conn).get_columns("monitored_sites")
            if col["name"] != "notification_list_id"
        ]
        original_sql = conn.execute(text(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'monitored_sites'"
        )).scalar_one()
        has_autoincrement = "AUTOINCREMENT" in original_sql.upper()
        sequence = None
        if has_autoincrement:
            sequence = conn.execute(text(
                "SELECT seq FROM sqlite_sequence WHERE name = 'monitored_sites'"
            )).scalar_one_or_none()
        objects = conn.execute(text(
            "SELECT sql FROM sqlite_master WHERE tbl_name = 'monitored_sites' "
            "AND type IN ('index', 'trigger') AND sql IS NOT NULL"
        )).scalars().all()
        original = Table(
            "monitored_sites", MetaData(), autoload_with=conn,
            include_columns=columns, resolve_fks=False,
        )
        temporary = original.to_metadata(MetaData(), name="monitored_sites__v7_tmp")
        if has_autoincrement:
            temporary.dialect_options["sqlite"]["autoincrement"] = True
        conn.execute(CreateTable(temporary))
        names = ", ".join(_quote_ident(conn, name) for name in columns)
        conn.execute(text(f'INSERT INTO "monitored_sites__v7_tmp" ({names}) SELECT {names} FROM "monitored_sites"'))
        conn.execute(text('DROP TABLE "monitored_sites"'))
        conn.execute(text('ALTER TABLE "monitored_sites__v7_tmp" RENAME TO "monitored_sites"'))
        if sequence is not None:
            conn.execute(text("DELETE FROM sqlite_sequence WHERE name = 'monitored_sites'"))
            conn.execute(text(
                "INSERT INTO sqlite_sequence (name, seq) VALUES ('monitored_sites', :seq)"
            ), {"seq": sequence})
        for ddl in objects:
            conn.execute(text(ddl))
    else:
        drop_column(conn, "monitored_sites", "notification_list_id")
    conn.execute(text(f"DROP TABLE IF EXISTS {_quote_ident(conn, 'distribution_lists')}"))
    if table_exists(conn, "schema_versions"):
        conn.execute(text("DELETE FROM schema_versions WHERE version = 7"))


def _upgrade_v7_to_v8(conn: Connection, inspector: Inspector) -> None:
    """Add nullable development notification previews."""
    _ = inspector
    add_column(conn, "scan_executions", "notification_preview_subject", "VARCHAR(500) NULL", "VARCHAR(500) NULL")
    add_column(conn, "scan_executions", "notification_preview_recipients", "JSON NULL", "TEXT NULL")
    add_column(conn, "scan_executions", "notification_preview_html", "MEDIUMTEXT NULL", "TEXT NULL")


def _downgrade_v8_to_v7(conn: Connection, inspector: Inspector) -> None:
    """Remove development notification previews."""
    _ = inspector
    for column in ("notification_preview_html", "notification_preview_recipients", "notification_preview_subject"):
        drop_column(conn, "scan_executions", column)
    if table_exists(conn, "schema_versions"):
        conn.execute(text("DELETE FROM schema_versions WHERE version = 8"))


def _upgrade_v8_to_v9(conn: Connection, inspector: Inspector) -> None:
    """Add cron fields and migrate representable legacy intervals."""
    _ = inspector
    fields = {
        "cron_minute": "0", "cron_hour": "*", "cron_day": "*",
        "cron_month": "*", "cron_day_of_week": "*",
    }
    for column, default in fields.items():
        add_column(conn, "monitored_sites", column, f"VARCHAR(64) NOT NULL DEFAULT '{default}'")
    if not table_exists(conn, "monitored_sites"):
        return
    for column, default in fields.items():
        quoted = _quote_ident(conn, column)
        conn.execute(
            text(f"UPDATE monitored_sites SET {quoted} = :default WHERE {quoted} IS NULL OR TRIM({quoted}) = ''"),
            {"default": default},
        )
    if not column_exists(conn, "monitored_sites", "scan_interval_minutes"):
        return
    if table_exists(conn, "schema_versions") and conn.execute(
        text("SELECT 1 FROM schema_versions WHERE version = 9")
    ).scalar():
        return
    rows = conn.execute(text(
        "SELECT id, scan_interval_minutes FROM monitored_sites "
        "WHERE cron_minute = '0' AND cron_hour = '*'"
    )).all()
    for site_id, interval in rows:
        minute, hour = "0", "*"
        if interval is not None and 0 < interval < 60 and 60 % interval == 0:
            minute = f"*/{interval}"
        elif interval is not None and 60 < interval < 1440 and interval % 60 == 0:
            hour = f"*/{interval // 60}"
        elif interval != 60:
            logger.warning(
                "Intervallo %s minuti del sito %s non rappresentabile: cron predefinito 0 * * * *.",
                interval, site_id,
            )
        conn.execute(
            text("UPDATE monitored_sites SET cron_minute = :minute, cron_hour = :hour WHERE id = :id"),
            {"minute": minute, "hour": hour, "id": site_id},
        )


def _downgrade_v9_to_v8(conn: Connection, inspector: Inspector) -> None:
    """Remove cron fields without dropping the legacy interval."""
    _ = inspector
    for column in ("cron_day_of_week", "cron_month", "cron_day", "cron_hour", "cron_minute"):
        drop_column(conn, "monitored_sites", column)
    if table_exists(conn, "schema_versions"):
        conn.execute(text("DELETE FROM schema_versions WHERE version = 9"))



def _upgrade_v9_to_v10(conn: Connection, inspector: Inspector) -> None:
    """Add phash_threshold column to monitored_sites."""
    _ = inspector
    add_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="phash_threshold",
        mysql_definition="INT NOT NULL DEFAULT 8",
        sqlite_definition="INTEGER NOT NULL DEFAULT 8",
    )
    # Backfill existing rows to ensure data consistency
    if table_exists(conn, "monitored_sites"):
        conn.execute(
            text("UPDATE monitored_sites SET phash_threshold = 8 WHERE phash_threshold IS NULL")
        )


def _downgrade_v10_to_v9(conn: Connection, inspector: Inspector) -> None:
    """Remove phash_threshold column from monitored_sites."""
    _ = inspector
    drop_column(
        conn=conn,
        table_name="monitored_sites",
        column_name="phash_threshold",
    )


def _upgrade_v10_to_v11(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    for column in ("simulated_agents_count", "simulated_referers_count"):
        add_column(conn, "monitored_sites", column, "INT NOT NULL DEFAULT 1", "INTEGER NOT NULL DEFAULT 1")
    for column in ("simulated_agent", "simulated_referer"):
        add_column(conn, "scan_page_results", column, "VARCHAR(255) NULL")
    for column in ("simulated_agents", "simulated_referers"):
        add_column(conn, "scan_executions", column, "JSON NULL", "TEXT NULL")


def _downgrade_v11_to_v10(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    for table, columns in (
        ("scan_executions", ("simulated_referers", "simulated_agents")),
        ("scan_page_results", ("simulated_referer", "simulated_agent")),
        ("monitored_sites", ("simulated_referers_count", "simulated_agents_count")),
    ):
        for column in columns:
            drop_column(conn, table, column)


def _upgrade_v11_to_v12(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    add_column(conn, "monitored_sites", "save_coherent_as_baseline",
               "BOOLEAN NOT NULL DEFAULT 0", "BOOLEAN NOT NULL DEFAULT 0")


def _downgrade_v12_to_v11(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    drop_column(conn, "monitored_sites", "save_coherent_as_baseline")


def _upgrade_v12_to_v13(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    add_column(conn, "scan_page_results", "baseline_promoted",
               "BOOLEAN NOT NULL DEFAULT 0", "BOOLEAN NOT NULL DEFAULT 0")


def _downgrade_v13_to_v12(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    drop_column(conn, "scan_page_results", "baseline_promoted")


def _upgrade_v13_to_v14(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    columns = (
        ("static_language", "VARCHAR(16) NULL"),
        ("random_languages_count", "INTEGER NULL"),
        ("simulated_agents_count", "INTEGER NULL"),
        ("simulated_referers_count", "INTEGER NULL"),
    )
    for column, definition in columns:
        add_column(conn, "scan_executions", column, definition, definition)

    if not table_exists(conn, "scan_executions") or not table_exists(conn, "monitored_sites"):
        return

    conn.execute(
        text(
            "UPDATE scan_executions SET static_language = "
            "(SELECT static_language FROM monitored_sites "
            "WHERE monitored_sites.id = scan_executions.site_id) "
            "WHERE static_language IS NULL"
        )
    )

    json_length = (
        "JSON_LENGTH"
        if conn.dialect.name in {"mysql", "mariadb"}
        else "json_array_length"
    )
    languages_expr = (
        f"CASE WHEN {json_length}(languages_used) > 0 "
        f"THEN {json_length}(languages_used) - 1 END"
        if column_exists(conn, "scan_executions", "languages_used")
        else "NULL"
    )
    conn.execute(
        text(
            "UPDATE scan_executions SET random_languages_count = COALESCE("
            f"{languages_expr}, "
            "(SELECT random_languages_count FROM monitored_sites "
            "WHERE monitored_sites.id = scan_executions.site_id)) "
            "WHERE random_languages_count IS NULL"
        )
    )
    for column in ("simulated_agents_count", "simulated_referers_count"):
        source_column = column.removesuffix("_count")
        source_expr = (
            f"{json_length}({source_column})"
            if column_exists(conn, "scan_executions", source_column)
            else "NULL"
        )
        conn.execute(
            text(
                f"UPDATE scan_executions SET {column} = COALESCE("
                f"{source_expr}, "
                f"(SELECT {column} FROM monitored_sites "
                "WHERE monitored_sites.id = scan_executions.site_id)) "
                f"WHERE {column} IS NULL"
            )
        )


def _downgrade_v14_to_v13(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    for column in (
        "simulated_referers_count",
        "simulated_agents_count",
        "random_languages_count",
        "static_language",
    ):
        drop_column(conn, "scan_executions", column)


def _upgrade_v14_to_v15(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    snapshot_columns = (
        ("baseline_screenshot_path", "VARCHAR(512) NULL"),
        ("baseline_raw_html_path", "VARCHAR(512) NULL"),
        ("baseline_normalized_text_path", "VARCHAR(512) NULL"),
        ("baseline_content_hash", "VARCHAR(64) NULL"),
        ("baseline_updated_at", "DATETIME NULL"),
        ("baseline_approved_by", "VARCHAR(150) NULL"),
    )
    for column, definition in snapshot_columns:
        add_column(conn, "scan_page_results", column, definition, definition)
    add_column(
        conn,
        "scan_executions",
        "notification_preview_text",
        "MEDIUMTEXT NULL",
        "TEXT NULL",
    )


def _downgrade_v15_to_v14(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    drop_column(conn, "scan_executions", "notification_preview_text")
    for column in (
        "baseline_approved_by",
        "baseline_updated_at",
        "baseline_content_hash",
        "baseline_normalized_text_path",
        "baseline_raw_html_path",
        "baseline_screenshot_path",
    ):
        drop_column(conn, "scan_page_results", column)


def _upgrade_v15_to_v16(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    add_column(
        conn,
        "monitored_sites",
        "never_monitor_pages",
        "JSON NULL",
        "TEXT NOT NULL DEFAULT '[]'",
    )
    if table_exists(conn, "monitored_sites"):
        conn.execute(
            text(
                "UPDATE monitored_sites SET never_monitor_pages = '[]' "
                "WHERE never_monitor_pages IS NULL"
            )
        )
        if conn.dialect.name in {"mysql", "mariadb"}:
            modify_column(conn, "monitored_sites", "never_monitor_pages", "JSON NOT NULL")


def _downgrade_v16_to_v15(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    drop_column(conn, "monitored_sites", "never_monitor_pages")


def _upgrade_v16_to_v17(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    add_column(
        conn,
        "monitored_sites",
        "consider_suspicious_with_anomalies",
        "TINYINT(1) NOT NULL DEFAULT 1",
        "BOOLEAN NOT NULL DEFAULT 1",
    )
    if column_exists(conn, "monitored_sites", "consider_suspicious_with_anomalies"):
        conn.execute(text(
            "UPDATE monitored_sites SET consider_suspicious_with_anomalies = 1 "
            "WHERE consider_suspicious_with_anomalies IS NULL"
        ))


def _downgrade_v17_to_v16(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    drop_column(conn, "monitored_sites", "consider_suspicious_with_anomalies")
    if table_exists(conn, "schema_versions"):
        conn.execute(text("DELETE FROM schema_versions WHERE version = :ver"), {"ver": 17})


def _upgrade_v17_to_v18(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    add_column(conn, "monitored_sites", "security_check_policy",
               "VARCHAR(20) NOT NULL DEFAULT 'autonomous'")
    if column_exists(conn, "monitored_sites", "security_check_policy"):
        conn.execute(text(
            "UPDATE monitored_sites SET security_check_policy = 'autonomous' "
            "WHERE security_check_policy IS NULL"
        ))
    add_column(conn, "scan_page_results", "security_check", "JSON NULL", "TEXT NULL")


def _downgrade_v18_to_v17(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    drop_column(conn, "scan_page_results", "security_check")
    drop_column(conn, "monitored_sites", "security_check_policy")
    if table_exists(conn, "schema_versions"):
        conn.execute(text("DELETE FROM schema_versions WHERE version = :ver"), {"ver": 18})


def _set_security_policy_definition(
    conn: Connection, *, upgrade: bool, backfill_existing: bool = True,
) -> None:
    if not column_exists(conn, "monitored_sites", "security_check_policy"):
        return
    default = "autonomous_evidence_only" if upgrade else "autonomous"
    if conn.dialect.name in {"mysql", "mariadb"}:
        if not upgrade:
            conn.execute(text(
                "UPDATE monitored_sites SET security_check_policy = 'autonomous' "
                "WHERE security_check_policy = 'autonomous_evidence_only'"
            ))
        modify_column(conn, "monitored_sites", "security_check_policy",
                      f"VARCHAR(32) NOT NULL DEFAULT '{default}'")
        if upgrade and backfill_existing:
            conn.execute(text("UPDATE monitored_sites SET security_check_policy = 'autonomous_evidence_only'"))
        return

    # SQLite cannot alter a column definition; preserve the remaining table schema.
    temporary = "security_check_policy_v19_tmp"
    if column_exists(conn, "monitored_sites", temporary):
        raise RuntimeError(f"Colonna temporanea inattesa: monitored_sites.{temporary}")
    with conn.begin_nested():
        add_column(conn, "monitored_sites", temporary, f"VARCHAR(32) NOT NULL DEFAULT '{default}'")
        if upgrade and backfill_existing:
            conn.execute(text(
                "UPDATE monitored_sites SET security_check_policy_v19_tmp = 'autonomous_evidence_only'"
            ))
        elif upgrade:
            conn.execute(text(
                "UPDATE monitored_sites SET security_check_policy_v19_tmp = security_check_policy"
            ))
        else:
            conn.execute(text(
                "UPDATE monitored_sites SET security_check_policy_v19_tmp = "
                "CASE WHEN security_check_policy = 'autonomous_evidence_only' THEN 'autonomous' "
                "ELSE security_check_policy END"
            ))
        drop_column(conn, "monitored_sites", "security_check_policy")
        conn.execute(text(
            "ALTER TABLE monitored_sites RENAME COLUMN security_check_policy_v19_tmp TO security_check_policy"
        ))


def _upgrade_v18_to_v19(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    already_applied = table_exists(conn, "schema_versions") and conn.execute(
        text("SELECT 1 FROM schema_versions WHERE version = 19")
    ).scalar() is not None
    if not already_applied:
        _set_security_policy_definition(conn, upgrade=True)


def _downgrade_v19_to_v18(conn: Connection, inspector: Inspector) -> None:
    _ = inspector
    _set_security_policy_definition(conn, upgrade=False)
    if table_exists(conn, "schema_versions"):
        conn.execute(text("DELETE FROM schema_versions WHERE version = :ver"), {"ver": 19})


MIGRATIONS: list[MigrationRevision] = [
    MigrationRevision(
        version=2,
        description="Add context_description and evaluate_random_languages_with_llm to monitored_sites",
        upgrade=_upgrade_v1_to_v2,
        downgrade=_downgrade_v2_to_v1,
    ),
    MigrationRevision(
        version=3,
        description="Normalize monitored_sites context_description and evaluate_random_languages_with_llm columns and defaults",
        upgrade=_upgrade_v2_to_v3,
        downgrade=_downgrade_v3_to_v2,
    ),
    MigrationRevision(
        version=4,
        description="Add static_language and random_languages_count to monitored_sites",
        upgrade=_upgrade_v3_to_v4,
        downgrade=_downgrade_v4_to_v3,
    ),
    MigrationRevision(
        version=5,
        description="Add cooperative scan cancellation flag to scan_executions",
        upgrade=_upgrade_v4_to_v5,
        downgrade=_downgrade_v5_to_v4,
    ),
    MigrationRevision(
        version=6,
        description="Add fixed_pages JSON list to monitored_sites",
        upgrade=_upgrade_v5_to_v6,
        downgrade=_downgrade_v6_to_v5,
    ),
    MigrationRevision(
        version=7,
        description="Add distribution_lists table and monitored_sites.notification_list_id",
        upgrade=_upgrade_v6_to_v7,
        downgrade=_downgrade_v7_to_v6,
    ),
    MigrationRevision(
        version=8,
        description="Add development email notification preview columns to scan_executions",
        upgrade=_upgrade_v7_to_v8,
        downgrade=_downgrade_v8_to_v7,
    ),
    MigrationRevision(
        version=9,
        description="Add cron scheduling fields to monitored_sites",
        upgrade=_upgrade_v8_to_v9,
        downgrade=_downgrade_v9_to_v8,
    ),
    MigrationRevision(
        version=10,
        description="Add phash_threshold to monitored_sites",
        upgrade=_upgrade_v9_to_v10,
        downgrade=_downgrade_v10_to_v9,
    ),
    MigrationRevision(
        version=11,
        description="Add simulated agent and referer settings and scan results",
        upgrade=_upgrade_v10_to_v11,
        downgrade=_downgrade_v11_to_v10,
    ),
    MigrationRevision(
        version=12,
        description="Add automatic COHERENT baseline setting to monitored_sites",
        upgrade=_upgrade_v11_to_v12,
        downgrade=_downgrade_v12_to_v11,
    ),
    MigrationRevision(
        version=13,
        description="Track scan results promoted to a new static baseline",
        upgrade=_upgrade_v12_to_v13,
        downgrade=_downgrade_v13_to_v12,
    ),
    MigrationRevision(
        version=14,
        description="Snapshot per-scan simulation settings for per-page selection",
        upgrade=_upgrade_v13_to_v14,
        downgrade=_downgrade_v14_to_v13,
    ),
    MigrationRevision(
        version=15,
        description="Snapshot comparison baselines and persist complete notification previews",
        upgrade=_upgrade_v14_to_v15,
        downgrade=_downgrade_v15_to_v14,
    ),
    MigrationRevision(
        version=16,
        description="Add never_monitor_pages JSON list to monitored_sites",
        upgrade=_upgrade_v15_to_v16,
        downgrade=_downgrade_v16_to_v15,
    ),
    MigrationRevision(
        version=17,
        description="Add per-site policy for suspicious LLM review reasons",
        upgrade=_upgrade_v16_to_v17,
        downgrade=_downgrade_v17_to_v16,
    ),
    MigrationRevision(
        version=18,
        description="Add per-site security policy and per-page security reports",
        upgrade=_upgrade_v17_to_v18,
        downgrade=_downgrade_v18_to_v17,
    ),
    MigrationRevision(
        version=19,
        description="Change default security-check policy to autonomous_evidence_only",
        upgrade=_upgrade_v18_to_v19,
        downgrade=_downgrade_v19_to_v18,
    ),
]


def _record_schema_version(conn: Connection, version: int, description: str) -> None:
    """Insert or update a schema_versions row."""
    exists = conn.execute(
        text("SELECT 1 FROM schema_versions WHERE version = :ver"),
        {"ver": version},
    ).scalar()
    if exists:
        conn.execute(
            text(
                "UPDATE schema_versions SET description = :desc, applied_at = :ts WHERE version = :ver"
            ),
            {"ver": version, "desc": description, "ts": utcnow()},
        )
    else:
        conn.execute(
            text(
                "INSERT INTO schema_versions (version, description, applied_at) "
                "VALUES (:ver, :desc, :ts)"
            ),
            {"ver": version, "desc": description, "ts": utcnow()},
        )


def get_current_schema_version(target_engine: Engine | None = None) -> int | None:
    """Return MAX(version) from schema_versions, or None if schema_versions does not exist."""
    bind_engine = target_engine or engine
    try:
        with bind_engine.connect() as conn:
            if not table_exists(conn, "schema_versions"):
                return None
            max_ver = conn.execute(text("SELECT MAX(version) FROM schema_versions")).scalar()
            return int(max_ver) if max_ver is not None else None
    except Exception as exc:
        logger.warning("Unable to read db_schema_version: %s", exc)
        return None


def _get_description_for_version(version: int) -> str:
    if version == 1:
        return BASELINE_V1_DESCRIPTION
    for mig in MIGRATIONS:
        if mig.version == version:
            return mig.description
    return f"Schema revision v{version}"


def run_migrations(
    target_engine: Engine | None = None,
    target_version: int = TARGET_SCHEMA_VERSION,
) -> int:
    """Execute deterministic schema initialization or incremental upgrades up to target_version."""
    import app.models.domain  # noqa: F401 - ensure all ORM models are registered

    bind_engine = target_engine or engine

    with bind_engine.begin() as conn:
        existing_tables = set(inspect(conn).get_table_names())
        has_schema_versions = "schema_versions" in existing_tables
        has_monitored_sites = "monitored_sites" in existing_tables

        # Scenario A: Fresh empty database -> create full latest schema and stamp target_version
        if not has_schema_versions and not has_monitored_sites:
            Base.metadata.create_all(bind=conn)
            _record_schema_version(
                conn=conn,
                version=target_version,
                description=_get_description_for_version(target_version),
            )
            logger.info(
                "Initialized fresh database schema directly at version %s.", target_version
            )
            return target_version

        # Scenario B: Pre-existing v1.0.0 database (monitored_sites exists, schema_versions absent)
        if not has_schema_versions and has_monitored_sites:
            SchemaVersion.__table__.create(bind=conn, checkfirst=True)
            _record_schema_version(
                conn=conn,
                version=1,
                description=BASELINE_V1_DESCRIPTION,
            )
            current_version = 1
            logger.info("Registered pre-existing v1.0.0 database at baseline schema version 1.")
        else:
            # Scenario C: Already versioned database
            max_ver = conn.execute(text("SELECT MAX(version) FROM schema_versions")).scalar()
            if max_ver is None:
                if has_monitored_sites:
                    _record_schema_version(conn, 1, BASELINE_V1_DESCRIPTION)
                    current_version = 1
                else:
                    Base.metadata.create_all(bind=conn)
                    _record_schema_version(
                        conn, target_version, _get_description_for_version(target_version)
                    )
                    return target_version
            else:
                current_version = int(max_ver)

        # Apply any pending migrations in ascending version order
        pending = [
            m for m in sorted(MIGRATIONS, key=lambda x: x.version)
            if current_version < m.version <= target_version
        ]
        for migration in pending:
            logger.info(
                "Applying database migration v%s -> v%s: %s",
                current_version,
                migration.version,
                migration.description,
            )
            migration.upgrade(conn, inspect(conn))
            _record_schema_version(
                conn=conn,
                version=migration.version,
                description=migration.description,
            )
            current_version = migration.version

        # A previously stamped v19 may have the original short column/default.
        if current_version == 19 and target_version >= 19 and table_exists(conn, "monitored_sites"):
            columns = inspect(conn).get_columns("monitored_sites")
            policy_column = next((col for col in columns if col["name"] == "security_check_policy"), None)
            if policy_column is None:
                raise RuntimeError("Schema v19 incompleto: security_check_policy mancante.")
            length = getattr(policy_column["type"], "length", None)
            default = str(policy_column.get("default") or "").strip("'\"()")
            if (
                length is None or length < len("autonomous_evidence_only")
                or default != "autonomous_evidence_only" or policy_column.get("nullable", True)
            ):
                logger.warning("Correzione definizione security_check_policy v19 senza modificare i valori.")
                _set_security_policy_definition(conn, upgrade=True, backfill_existing=False)

        # Ensure any newly added tables in metadata also exist
        tables = [
            table for table in Base.metadata.sorted_tables
            if target_version >= 7 or table.name != "distribution_lists"
        ]
        Base.metadata.create_all(bind=conn, tables=tables)
        return current_version


@contextmanager
def _downgrade_transaction(bind_engine: Engine) -> Iterator[Connection]:
    with bind_engine.connect() as conn:
        sqlite = conn.dialect.name == "sqlite"
        foreign_keys_enabled = False
        if sqlite:
            foreign_keys_enabled = bool(conn.exec_driver_sql("PRAGMA foreign_keys").scalar())
            conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
            conn.commit()
        try:
            with conn.begin():
                if sqlite:
                    conn.exec_driver_sql("BEGIN")
                yield conn
        finally:
            if sqlite and foreign_keys_enabled:
                conn.exec_driver_sql("PRAGMA foreign_keys=ON")
                conn.commit()


def downgrade_migrations(
    target_engine: Engine | None = None,
    target_version: int = 1,
) -> int:
    """Roll back applied migrations in descending order down to target_version."""
    bind_engine = target_engine or engine

    with _downgrade_transaction(bind_engine) as conn:
        if not table_exists(conn, "schema_versions"):
            raise RuntimeError("Table 'schema_versions' does not exist; cannot downgrade.")

        max_ver = conn.execute(text("SELECT MAX(version) FROM schema_versions")).scalar()
        current_version = int(max_ver) if max_ver is not None else 1

        if current_version <= target_version:
            logger.info(
                "Database already at version %s (target downgrade %s); nothing to do.",
                current_version,
                target_version,
            )
            return current_version

        to_rollback = [
            m for m in sorted(MIGRATIONS, key=lambda x: x.version, reverse=True)
            if target_version < m.version <= current_version
        ]
        for migration in to_rollback:
            logger.info(
                "Rolling back database migration v%s: %s",
                migration.version,
                migration.description,
            )
            migration.downgrade(conn, inspect(conn))
            conn.execute(
                text("DELETE FROM schema_versions WHERE version = :ver"),
                {"ver": migration.version},
            )

        new_max = conn.execute(text("SELECT MAX(version) FROM schema_versions")).scalar()
        if new_max is None:
            _record_schema_version(
                conn=conn,
                version=target_version,
                description=_get_description_for_version(target_version),
            )
            return target_version
        return int(new_max)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint: python -m app.core.migrations [status|upgrade|downgrade]."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    parser = argparse.ArgumentParser(
        description="OGS Web Integrity Sentinel - Database Schema Migration CLI"
    )
    parser.add_argument(
        "command",
        nargs="?",
        default="status",
        choices=["status", "upgrade", "downgrade"],
        help="Migration action to execute (default: status)",
    )
    parser.add_argument(
        "--target-version",
        type=int,
        default=None,
        help="Explicit target schema version for upgrade or downgrade",
    )
    args = parser.parse_args(argv)

    if args.command == "status":
        current = get_current_schema_version(engine)
        print(f"Current DB schema version : {current if current is not None else 'uninitialized'}")
        print(f"Target application version: {TARGET_SCHEMA_VERSION}")
        with engine.connect() as conn:
            if table_exists(conn, "schema_versions"):
                rows = conn.execute(
                    text("SELECT version, description, applied_at FROM schema_versions ORDER BY version ASC")
                ).fetchall()
                for row in rows:
                    print(f"  - v{row[0]} | {row[2]} | {row[1]}")
        return 0

    if args.command == "upgrade":
        dest = args.target_version if args.target_version is not None else TARGET_SCHEMA_VERSION
        final_ver = run_migrations(engine, target_version=dest)
        print(f"Database upgraded successfully to schema version v{final_ver}.")
        return 0

    if args.command == "downgrade":
        dest = args.target_version if args.target_version is not None else 1
        final_ver = downgrade_migrations(engine, target_version=dest)
        print(f"Database downgraded successfully to schema version v{final_ver}.")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())