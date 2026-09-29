import os
import sys

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../")))

users = {
    "devsecops_lead": {
        "role": "devsecops",
        "clearance": 4,
        "department": "DevSecOps",
        "active": True,
    },
    "security_engineer": {
        "role": "security_engineer",
        "clearance": 3,
        "department": "Security Engineering",
        "active": True,
    },
    "automation_tech": {
        "role": "automation",
        "clearance": 2,
        "department": "Automation",
        "active": True,
    },
    "api_developer": {
        "role": "api_developer",
        "clearance": 2,
        "department": "API",
        "active": True,
    },
    "sandbox_env": {
        "role": "sandbox",
        "clearance": 1,
        "department": "Testing",
        "active": False,
    },
}
resources = [
    ("security_pipelines", 4),
    ("secure_coding_standards", 3),
    ("automation_scripts", 2),
    ("api_specifications", 2),
    ("threat_models", 4),
    ("testing_frameworks", 1),
    ("security_gates", 3),
    ("vulnerability_scans", 4),
    ("integration_tests", 2),
    ("mock_services", 1),
]
security_levels = ("Sandbox", "Development", "Secure", "Production Critical")
blocked_users = {"sandbox_env", "pipeline_breach", "automation_fail"}


def run_task2():
    print("\n--- Завдання 2 ---")
    for res, level in resources:
        print(f"Ресурс: {res} ({security_levels[level - 1]})")

    for u_name, u_data in users.items():
        for res, res_level in resources:
            if u_name not in users:
                result = "DENY (User not found)"
            elif u_name in blocked_users:
                result = "DENY (User is blocked)"
            elif not u_data.get("active"):
                result = "DENY (Account inactive)"
            elif u_data.get("clearance", 0) >= res_level:
                result = "ALLOW"
            else:
                result = "DENY (Insufficient clearance)"
            print(f"user=[{u_name}] resource=[{res}] -> {result}")
