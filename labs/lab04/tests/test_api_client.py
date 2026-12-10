"""Перевірка NVD-клієнта з підміною мережевого запиту."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

CVE = "CVE-2099-10001"


def test_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("key", ["", "  ", "\t\n"])
def test_blank_key_is_ignored(monkeypatch, key):
    monkeypatch.setenv("NVD_API_KEY", key)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_headers_with_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  test-key-not-real  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "test-key-not-real",
    }


def test_fetch_uses_one_correct_request(monkeypatch):
    payload = {"vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = payload
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response(CVE) == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": CVE},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_sends_fake_key_in_header(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-only  ")
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = {"vulnerabilities": []}
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    api_client.fetch_response(CVE)
    assert fake_get.call_args.kwargs["headers"]["apiKey"] == "fake-only"
    assert fake_get.call_args.kwargs["params"] == {"cveId": CVE}


@pytest.mark.parametrize(
    "exception", [requests.exceptions.Timeout, requests.exceptions.ConnectionError]
)
def test_fetch_handles_connection_errors(monkeypatch, exception):
    monkeypatch.setattr(
        api_client.requests, "get", Mock(side_effect=exception("secret"))
    )
    with pytest.raises(api_client.ApiClientError) as caught:
        api_client.fetch_response(CVE)
    assert "secret" not in str(caught.value)


def test_fetch_handles_http_error(monkeypatch):
    response = Mock(spec=requests.Response)
    response.status_code = 404
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "hidden details", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.ApiClientError, match="404") as caught:
        api_client.fetch_response(CVE)
    assert "hidden details" not in str(caught.value)


@pytest.mark.parametrize("status", [301, 302, 204, 206])
def test_fetch_rejects_unexpected_status(monkeypatch, status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.ApiClientError, match="Неочікуваний HTTP-статус"):
        api_client.fetch_response(CVE)


def test_fetch_handles_invalid_json(monkeypatch):
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.ApiClientError, match="некоректний JSON"):
        api_client.fetch_response(CVE)
