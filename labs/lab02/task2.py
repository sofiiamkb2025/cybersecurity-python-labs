import argparse
import csv
import json
import logging
import re
from pathlib import Path

# Створюємо власний логер замість використання кореневого
logger = logging.getLogger(__name__)


def parse_domain(email_str: str) -> str:
    match = re.search(r"@([\w.-]+)", email_str)
    return match.group(1).lower() if match else ""


def parse_raw_mail_log(file_path: Path) -> list[dict]:
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()
    except FileNotFoundError:
        logger.error(f"Файл логу не знайдено за шляхом: {file_path}")
        return []
    except PermissionError:
        logger.error(f"Немає доступу для читання файлу: {file_path}")
        return []
    except OSError as e:
        logger.error(f"Помилка читання файлу {file_path}: {e}")
        return []

    raw_blocks = content.split("--- MESSAGE ---")
    emails = []

    for idx, block in enumerate(raw_blocks, start=1):
        block = block.strip()
        if not block:
            continue

        headers = {
            "id": idx,
            "from": "",
            "return_path": "",
            "reply_to": "",
            "subject": "",
            "received": [],
        }

        for line in block.splitlines():
            line = line.strip()
            if line.startswith("From:"):
                headers["from"] = line.split(":", 1)[1].strip()
            elif line.startswith("Return-Path:"):
                headers["return_path"] = line.split(":", 1)[1].strip()
            elif line.startswith("Reply-To:"):
                headers["reply_to"] = line.split(":", 1)[1].strip()
            elif line.startswith("Subject:"):
                headers["subject"] = line.split(":", 1)[1].strip()
            elif line.startswith("Received:"):
                headers["received"].append(line.split(":", 1)[1].strip())

        emails.append(headers)

    return emails


def analyze_email_headers(mail_log_path: Path, keywords_path: Path) -> list[dict]:
    try:
        with open(keywords_path, "r", encoding="utf-8") as f:
            stopwords = [line.strip().upper() for line in f if line.strip()]
    except FileNotFoundError:
        logger.error(f"Файл стоп-слів не знайдено за шляхом: {keywords_path}")
        stopwords = []
    except OSError as e:
        logger.error(f"Помилка читання стоп-слів з {keywords_path}: {e}")
        stopwords = []

    emails = parse_raw_mail_log(mail_log_path)
    results = []

    for email in emails:
        email_id = email["id"]
        sender = email["from"]
        return_path = email["return_path"]
        reply_to = email["reply_to"]
        subject = email["subject"]
        received_headers = email["received"]

        sender_domain = parse_domain(sender)
        return_domain = parse_domain(return_path)
        reply_domain = parse_domain(reply_to)

        mismatches = []
        if return_domain and sender_domain != return_domain:
            mismatches.append(f"From vs Return-Path ({sender_domain} != {return_domain})")
        if reply_domain and sender_domain != reply_domain:
            mismatches.append(f"From vs Reply-To ({sender_domain} != {reply_domain})")

        found_stopwords = [kw for kw in stopwords if kw in subject.upper()]
        hop_count = len(received_headers)

        risk_score = 0
        if mismatches:
            risk_score += 40
        if found_stopwords:
            risk_score += 30
        if hop_count > 3:
            risk_score += 20
        risk_score = min(100, risk_score)

        status = "LOW RISK"
        if risk_score >= 70:
            status = "CRITICAL PHISHING SUSPECT"
        elif risk_score >= 40:
            status = "SUSPICIOUS"

        results.append({
            "email_id": email_id,
            "sender": sender,
            "return_path": return_path,
            "reply_to": reply_to,
            "subject": subject,
            "mismatches": mismatches,
            "found_stopwords": found_stopwords,
            "hop_count": hop_count,
            "risk_score": risk_score,
            "status": status,
        })

    return results


def main():
    parser = argparse.ArgumentParser(description="Email Header Phishing Analyzer")
    parser.add_argument("--mail-log", type=Path, required=True, help="Шлях до файлу поштових логів")
    parser.add_argument("--suspicious-keywords", type=Path, required=True, help="Шлях до файлу стоп-слів")
    parser.add_argument("--out-json", type=Path, help="Вихідний JSON звіт")
    parser.add_argument("--out-csv", type=Path, help="Вихідний CSV звіт")
    parser.add_argument("--debug", action="store_true", help="Режим відлагодження")

    args = parser.parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    logger.info(f"Analyzing email headers dump from {args.mail_log}...")
    results = analyze_email_headers(args.mail_log, args.suspicious_keywords)
    logger.info(f"Total emails inspected: {len(results)}.\n")

    print("=== Phishing & Spoofing Audit Results ===")
    for res in results:
        if res["risk_score"] >= 40:
            print(f"[HIGH RISK] Email ID #{res['email_id']} | Status: {res['status']}")
            print(f"  Sender: \"{res['sender']}\" vs Return-Path: \"{res['return_path']}\"")
            if res["reply_to"]:
                print(f"  Reply-To: \"{res['reply_to']}\"")
            print(f"  Subject: \"{res['subject']}\"")
            print(f"  Stopwords Found: {res['found_stopwords']}")
            print(f"  Hop Count: {res['hop_count']} intermediate relays")
            print(f"  Risk Score: {res['risk_score']}/100\n")

    if args.out_json:
        try:
            with open(args.out_json, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=4, ensure_ascii=False)
            logger.info(f"Phishing audit summary exported to {args.out_json}")
        except PermissionError:
            logger.error(f"Немає прав для запису у файл: {args.out_json}")
        except OSError as e:
            logger.error(f"Помилка під час збереження JSON у {args.out_json}: {e}")

    if args.out_csv:
        try:
            with open(args.out_csv, "w", encoding="utf-8", newline="") as f:
                if results:
                    writer = csv.DictWriter(f, fieldnames=results[0].keys())
                    writer.writeheader()
                    writer.writerows(results)
            logger.info(f"Phishing audit summary exported to {args.out_csv}")
        except PermissionError:
            logger.error(f"Немає прав для запису у файл: {args.out_csv}")
        except OSError as e:
            logger.error(f"Помилка під час збереження CSV у {args.out_csv}: {e}")


if __name__ == "__main__":
    main()