import csv
import datetime
import hashlib
import json
import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../")))
from shared.student import VARIANT_NUMBER


class ValidationError(Exception):
    pass


def generate_hash(password: str, salt: str = "00000") -> str:
    if not password:
        raise ValueError("Пароль порожній")
    if len(password) < 8:
        raise ValidationError("Пароль закороткий")
    return hashlib.md5((password + salt).encode()).hexdigest()


def log_event(func):
    def wrapper(username, password):
        try:
            res = func(username, password)
            status = "success" if res else "failure"
        except (
            OSError,
            ValueError,
            ValidationError,
            FileNotFoundError,
            PermissionError,
        ):
            status = "failure"
            raise
        finally:
            log_data = {
                "event": "login",
                "user": username,
                "result": status,
                "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
                "args": [],
                "kwargs": {},
            }
            log_path = os.path.join(os.path.dirname(__file__), "data", "log.json")
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            try:
                with open(log_path, "a") as f:
                    json.dump(log_data, f)
                    f.write("\n")
            except (OSError, FileNotFoundError, PermissionError):
                pass
        return res

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    if not username or not password:
        raise ValueError("Порожній ввід")

    salt = f"{VARIANT_NUMBER:05d}"
    target_hash = generate_hash(password, salt)
    db_path = os.path.join(os.path.dirname(__file__), "data", "users.csv")

    try:
        with open(db_path, "r") as f:
            for row in csv.reader(f):
                if len(row) == 2 and row[0] == username and row[1] == target_hash:
                    return True
    except (OSError, FileNotFoundError, PermissionError):
        pass

    return False


def run_task3():
    print("\n--- Завдання 3 ---")
    users_to_register = [
        ("user1", "SuperPass123!"),
        ("user2", "ValidPass!"),
        ("user3", "QWERTY!123"),
        ("user4", "Mypass1234"),
        ("user5", "Secure_012"),
        ("user6", "PassWORD$9"),
        ("user7", "Testing@123"),
        ("user8", "HelloWorld!"),
        ("user9", "CyberSec12"),
        ("user10", "FinalPass#3"),
    ]
    db_path = os.path.join(os.path.dirname(__file__), "data", "users.csv")
    os.makedirs(os.path.dirname(db_path), exist_ok=True)

    try:
        with open(db_path, "w", newline="") as f:
            writer = csv.writer(f)
            for u, p in users_to_register:
                try:
                    writer.writerow([u, generate_hash(p, f"{VARIANT_NUMBER:05d}")])
                except (ValueError, ValidationError) as e:
                    print(f"Помилка створення хешу для {u}: {e}")
    except (OSError, FileNotFoundError, PermissionError) as e:
        print(f"Помилка доступу до файлу бази даних: {e}")

    try:
        print("Авторизація user1:", login("user1", "SuperPass123!"))
    except (
        OSError,
        ValueError,
        ValidationError,
        FileNotFoundError,
        PermissionError,
    ) as e:
        print(f"Помилка під час авторизації: {e}")
