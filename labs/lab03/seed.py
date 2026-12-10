"""Початкове заповнення БД з seed.json в одній транзакції."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from database import BASE_DIR, get_connection, initialize_database

SEED_FILE = BASE_DIR / "data" / "seed.json"


def seed_database() -> None:
    initialize_database()
    if not SEED_FILE.exists():
        print(f"Файл {SEED_FILE} не знайдено.")
        return

    with open(SEED_FILE, encoding="utf-8") as f:
        data = json.load(f)

    with closing(get_connection()) as conn:
        cat_count = conn.execute("SELECT COUNT(*) FROM categories").fetchone()[0]
        rec_count = conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]

        if cat_count > 0 or rec_count > 0:
            print("База даних вже містить дані. Заповнення скасовано.")
            return

        try:
            with conn:
                for cat in data.get("categories", []):
                    conn.execute(
                        "INSERT INTO categories (id, name) VALUES (?, ?)",
                        (cat["id"], cat["name"]),
                    )
                for rec in data.get("records", []):
                    conn.execute(
                        """
                        INSERT INTO records (code, title, category_id, value, status)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            rec["code"],
                            rec["title"],
                            rec["category_id"],
                            rec["value"],
                            rec["status"],
                        ),
                    )
            print("Базу даних успішно заповнено з seed.json.")
        except sqlite3.Error as e:
            print(f"Помилка заповнення бази (зміни скасовано): {e}")


if __name__ == "__main__":
    seed_database()
