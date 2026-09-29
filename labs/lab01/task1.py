import os
import random
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../")))

passwords = [
    "SIEM@An4lysis",
    "easy123",
    "SOC@Analyst",
    "observer",
    "Threat@Hunting",
    "viewer",
    "Incid3nt@Handle",
    "monitor",
    "Log@An4lysis",
    "watcher",
]
criteria = {
    "min_length": 9,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}
forbidden_passwords = {"easy123", "observer", "viewer", "monitor", "watcher", "admin"}


def run_task1():
    print("--- Завдання 1 ---")
    working_list = passwords + random.sample(passwords, 3)

    for p in working_list:
        is_forbidden = p in forbidden_passwords or len(p) < criteria["min_length"]
        h_dig = any(c.isdigit() for c in p)
        h_up = any(c.isupper() for c in p)
        h_low = any(c.islower() for c in p)
        h_spec = any(not c.isalnum() for c in p)

        meets_all = h_dig and h_up and h_low and h_spec
        meets_some = h_dig or h_up or h_low or h_spec

        if is_forbidden:
            status = "Заборонений"
        elif (
            meets_all
            and len(p) >= criteria["min_length"] + 4
            and working_list.count(p) == 1
        ):
            status = "Дуже сильний"
        elif (
            meets_all and criteria["min_length"] <= len(p) < criteria["min_length"] + 4
        ):
            status = "Сильний"
        elif len(p) >= criteria["min_length"] and meets_some:
            status = "Середній"
        elif meets_some:
            status = "Слабкий"
        else:
            status = "Заборонений"

        print(f"Пароль: {p:<15} | Статус: {status}")
