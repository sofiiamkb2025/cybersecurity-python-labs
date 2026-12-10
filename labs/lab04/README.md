# Лабораторна робота №4 — варіант 12

**Тема:** Інтеграція із зовнішніми Web API та автоматизоване тестування Python-коду.

**Студентка:** Мартинюк С. О.  
**Група:** КБ-209  
**Викладач:** Синявський О. Ю.

## Правило варіанта

Вибирається перша оцінка CVSS v3.1 із `type = Primary`, а якщо такої немає — перша оцінка списку.
Програма повертає `review`, коли одночасно виконуються:

- `baseScore >= 6.0`;
- `confidentialityImpact == "LOW"`.

За достатніх даних і невиконання хоча б однієї умови повертається `other`.
Стани `not_found`, `rejected` та `insufficient_data` розрізняються окремо.
Це навчальна перевірка, а не реальна оцінка ризику.

## Підготовка

Працювати з кореня репозиторію `cybersecurity-python-labs` у Python 3.12+.

```bash
python -m pip install -r requirements.txt
```

Номер варіанта зчитується з `shared/student.py`: `VARIANT_NUMBER = 12`.

## Запуск без інтернету

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

**Очікуваний `decision`: `other`**, оскільки в синтетичному записі `confidentialityImpact = HIGH`, а варіант 12 вимагає `LOW`.

## Один живий запит NVD (необов'язковий за недоступності сервісу)

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Для загальнодоступного пошуку ключ не обов'язковий. За наявності він передається тільки в HTTP-заголовку через змінну середовища `NVD_API_KEY`. Не записуйте справжній ключ у Git.

## Формат звіту

CLI виводить рівно один JSON-об'єкт із полями:

- `cve_id`, `variant`, `description`, `vuln_status`;
- `cvss_version`, `score`, `score_source`, `vector`;
- `rule` (поля `threshold`, `field`, `expected`), `observed`, `decision`.

Для відсутніх даних використовується `null`.
Коди завершення: `0` — звіт сформовано; `1` — помилка отримання або даних; `2` — неправильні аргументи чи варіант.
Повідомлення про помилки надходять у `stderr`.

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

У тестах використовується підміна мережевих функцій; справжні звернення Requests заборонені автоматичною фікстурою.
Тест порога окремо перевіряє значення `5.9`, `6.0` і `6.1`; рівність `6.0` повинна давати `review` за умови `LOW`.

## Підготовка до Git

```bash
git add labs/__init__.py labs/lab04 requirements.txt .gitignore
git diff --cached
git commit -m "Add lab 04 NVD API and pytest tests for variant 12"
git push origin main
```

Перед комітом перевірте вивід `git diff --cached` і переконайтеся, що не додали секрети або тимчасові файли.
