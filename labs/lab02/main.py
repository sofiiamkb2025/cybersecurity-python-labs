import argparse
import sys

from labs.lab02.task1 import Admin, AuditLog, User, UserAccount
from labs.lab02.task2 import main as run_task2


def run_demo():
    print("Завдання 1")
    audit = AuditLog()

    user = User("j_doe", "john.doe@example.com", role="Analyst")
    user.set_password("SecurePass123!")
    account = UserAccount(user, audit_log=audit)

    admin = Admin("admin_alex", "alex.admin@company.com", permissions=["READ", "WRITE"])
    admin.grant_permission("DELETE")

    print(f"Створено користувача: {user}")
    print(f"Створено адміна: {admin}\n")

    print("1. Спроба входу з правильним паролем:")
    success = account.login("j_doe", "SecurePass123!", "192.168.1.100")
    print(f"Успіх логіну: {success}, Сесія активна: {account.is_authenticated()}")

    print("\n2. Перевірка валідації email:")
    try:
        user.email = "bad_email_format"
    except ValueError as e:
        print(f"Перехоплено очікувану помилку: {e}")

    print("\n3. Перевірка прав адміністратора:")
    print(f"Адмін має право DELETE: {admin.has_permission('DELETE')}")

    print("\n4. Завершення сесії та записи журналу аудиту:")
    account.logout()
    for log in audit.show_all():
        print(
            f"  [{log.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}] {log.username} -> {log.action}"
        )


def main():
    parser = argparse.ArgumentParser(description="Лабораторна робота №2")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("demo", help="Запустити демонстрацію Завдання 1")

    analyze_parser = subparsers.add_parser(
        "analyze", help="Запустити CLI-утиліту Завдання 2"
    )
    analyze_parser.add_argument("--mail-log", required=True)
    analyze_parser.add_argument("--suspicious-keywords", required=True)
    analyze_parser.add_argument("--out-json")
    analyze_parser.add_argument("--out-csv")
    analyze_parser.add_argument("--debug", action="store_true")

    args = parser.parse_args()

    if args.command == "demo":
        run_demo()
    elif args.command == "analyze":
        sys.argv = [sys.argv[0]] + sys.argv[2:]
        run_task2()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
