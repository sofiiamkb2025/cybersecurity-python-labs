"""Шар роботи з базою даних (параметризовані SQL-запити)."""

import sqlite3
from typing import Any


class DataAccessError(Exception):
    """Базовий виняток шару доступу до даних."""


class EntityNotFoundError(DataAccessError):
    """Об'єкт не знайдено."""


class ConflictError(DataAccessError):
    """Порушення унікальності або зв'язків."""


def get_all_categories(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    cursor = conn.execute("SELECT id, name FROM categories ORDER BY id ASC")
    return [{"id": row[0], "name": row[1]} for row in cursor.fetchall()]


def create_category(conn: sqlite3.Connection, name: str) -> dict[str, Any]:
    try:
        with conn:
            cursor = conn.execute(
                "INSERT INTO categories (name) VALUES (?) RETURNING id, name",
                (name,),
            )
            row = cursor.fetchone()
            return {"id": row[0], "name": row[1]}
    except sqlite3.IntegrityError as e:
        raise ConflictError(f"Категорія '{name}' вже існує.") from e


def delete_category(conn: sqlite3.Connection, category_id: int) -> None:
    cursor = conn.execute("SELECT id FROM categories WHERE id = ?", (category_id,))
    if not cursor.fetchone():
        raise EntityNotFoundError(f"Категорію з id={category_id} не знайдено.")
    try:
        with conn:
            conn.execute("DELETE FROM categories WHERE id = ?", (category_id,))
    except sqlite3.IntegrityError as e:
        raise ConflictError("Неможливо видалити категорію, яка містить записи.") from e


def create_record(conn: sqlite3.Connection, data: dict[str, Any]) -> dict[str, Any]:
    cat_cursor = conn.execute(
        "SELECT name FROM categories WHERE id = ?", (data["category_id"],)
    )
    cat_row = cat_cursor.fetchone()
    if not cat_row:
        raise EntityNotFoundError(f"Категорію з id={data['category_id']} не знайдено.")

    try:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO records (code, title, category_id, value, status)
                VALUES (?, ?, ?, ?, ?)
                RETURNING id, code, title, category_id, value, status
                """,
                (
                    data["code"],
                    data["title"],
                    data["category_id"],
                    data["value"],
                    data["status"],
                ),
            )
            row = cursor.fetchone()
            return {
                "id": row[0],
                "code": row[1],
                "title": row[2],
                "category_id": row[3],
                "value": row[4],
                "status": row[5],
                "category_name": cat_row[0],
            }
    except sqlite3.IntegrityError as e:
        raise ConflictError(f"Запис із кодом '{data['code']}' вже існує.") from e


def get_record_by_id(conn: sqlite3.Connection, record_id: int) -> dict[str, Any]:
    cursor = conn.execute(
        """
        SELECT r.id, r.code, r.title, r.category_id, r.value, r.status, c.name
        FROM records r
        JOIN categories c ON r.category_id = c.id
        WHERE r.id = ?
        """,
        (record_id,),
    )
    row = cursor.fetchone()
    if not row:
        raise EntityNotFoundError(f"Запис з id={record_id} не знайдено.")
    return {
        "id": row[0],
        "code": row[1],
        "title": row[2],
        "category_id": row[3],
        "value": row[4],
        "status": row[5],
        "category_name": row[6],
    }


def get_records_filtered(
    conn: sqlite3.Connection,
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    if category_id is not None:
        cat_check = conn.execute(
            "SELECT id FROM categories WHERE id = ?", (category_id,)
        ).fetchone()
        if not cat_check:
            return []

    query = """
        SELECT r.id, r.code, r.title, r.category_id, r.value, r.status, c.name
        FROM records r
        JOIN categories c ON r.category_id = c.id
        WHERE 1=1
    """
    params: list[Any] = []

    if category_id is not None:
        query += " AND r.category_id = ?"
        params.append(category_id)
    if status is not None:
        query += " AND r.status = ?"
        params.append(status)
    if min_value is not None:
        query += " AND r.value >= ?"
        params.append(min_value)
    if q is not None:
        query += " AND instr(r.title, ?) > 0"
        params.append(q)

    query += " ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    cursor = conn.execute(query, params)
    return [
        {
            "id": row[0],
            "code": row[1],
            "title": row[2],
            "category_id": row[3],
            "value": row[4],
            "status": row[5],
            "category_name": row[6],
        }
        for row in cursor.fetchall()
    ]


def replace_record(
    conn: sqlite3.Connection, record_id: int, data: dict[str, Any]
) -> dict[str, Any]:
    check_r = conn.execute(
        "SELECT id FROM records WHERE id = ?", (record_id,)
    ).fetchone()
    if not check_r:
        raise EntityNotFoundError(f"Запис з id={record_id} не знайдено.")

    cat_row = conn.execute(
        "SELECT name FROM categories WHERE id = ?", (data["category_id"],)
    ).fetchone()
    if not cat_row:
        raise EntityNotFoundError(f"Категорію з id={data['category_id']} не знайдено.")

    try:
        with conn:
            conn.execute(
                """
                UPDATE records
                SET code = ?, title = ?, category_id = ?, value = ?, status = ?
                WHERE id = ?
                """,
                (
                    data["code"],
                    data["title"],
                    data["category_id"],
                    data["value"],
                    data["status"],
                    record_id,
                ),
            )
    except sqlite3.IntegrityError as e:
        raise ConflictError(f"Конфлікт унікальності коду '{data['code']}'.") from e

    return get_record_by_id(conn, record_id)


def delete_record(conn: sqlite3.Connection, record_id: int) -> None:
    check_r = conn.execute(
        "SELECT id FROM records WHERE id = ?", (record_id,)
    ).fetchone()
    if not check_r:
        raise EntityNotFoundError(f"Запис з id={record_id} не знайдено.")
    with conn:
        conn.execute("DELETE FROM records WHERE id = ?", (record_id,))


def bulk_create_records(
    conn: sqlite3.Connection, records_data: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    # 1. Перевіряємо дублікати всередині пакету
    codes_in_batch = [r["code"] for r in records_data]
    if len(codes_in_batch) != len(set(codes_in_batch)):
        raise ConflictError("Дубльований код всередині пакетного запиту.")

    # 2. Перевіряємо існування всіх категорій
    cat_ids = {r["category_id"] for r in records_data}
    placeholders = ",".join(["?"] * len(cat_ids))
    existing_cats = conn.execute(
        f"SELECT id, name FROM categories WHERE id IN ({placeholders})", list(cat_ids)
    ).fetchall()
    cat_map = {row[0]: row[1] for row in existing_cats}

    for cat_id in cat_ids:
        if cat_id not in cat_map:
            raise EntityNotFoundError(f"Категорію з id={cat_id} не знайдено.")

    # 3. Атомарна транзакція додавання
    created_records = []
    try:
        with conn:
            for item in records_data:
                cursor = conn.execute(
                    """
                    INSERT INTO records (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    RETURNING id, code, title, category_id, value, status
                    """,
                    (
                        item["code"],
                        item["title"],
                        item["category_id"],
                        item["value"],
                        item["status"],
                    ),
                )
                row = cursor.fetchone()
                created_records.append(
                    {
                        "id": row[0],
                        "code": row[1],
                        "title": row[2],
                        "category_id": row[3],
                        "value": row[4],
                        "status": row[5],
                        "category_name": cat_map[row[3]],
                    }
                )
        return created_records
    except sqlite3.IntegrityError as e:
        raise ConflictError("Один із кодів у пакеті вже існує в базі даних.") from e
