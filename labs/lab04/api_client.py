"""Безпечне отримання одного CVE-запису через NVD CVE API 2.0."""

import os

import requests

NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT = (3.05, 10)


class ApiClientError(ValueError):
    """Очікувана помилка доступу до NVD або декодування відповіді."""


def build_headers() -> dict[str, str]:
    """Формує заголовки; ключ береться зі змінної середовища під час виклику."""
    headers = {"Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key
    return headers


def fetch_response(cve_id: str) -> object:
    """Виконує один запит NVD і повертає декодований JSON без аналізу."""
    try:
        response = requests.get(
            NVD_CVE_URL,
            params={"cveId": cve_id},
            headers=build_headers(),
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
        )
        response.raise_for_status()
    except requests.exceptions.Timeout as exc:
        raise ApiClientError("Перевищено час очікування відповіді NVD.") from exc
    except requests.exceptions.ConnectionError as exc:
        raise ApiClientError("Не вдалося встановити з'єднання з NVD.") from exc
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else None
        if status is None:
            raise ApiClientError("NVD повернув HTTP-помилку.") from exc
        raise ApiClientError(f"NVD повернув HTTP-помилку {status}.") from exc
    except requests.exceptions.RequestException as exc:
        raise ApiClientError("Не вдалося виконати запит до NVD.") from exc

    if response.status_code != 200:
        raise ApiClientError(f"Неочікуваний HTTP-статус NVD: {response.status_code}.")

    try:
        return response.json()
    except ValueError as exc:
        raise ApiClientError("NVD повернув некоректний JSON.") from exc
