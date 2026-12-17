"""Extract the original fields from the measurement cards."""

from bs4 import BeautifulSoup, Tag

RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]


def field_text(card: Tag, selector: str) -> str:
    element = card.select_one(selector)
    return element.get_text(" ", strip=True) if element is not None else ""


def field_attribute(element: Tag | None, name: str) -> str:
    value = element.get(name) if element is not None else None
    return value.strip() if isinstance(value, str) else ""


def parse_page(html: str, source_file: str) -> list[dict]:
    soup = BeautifulSoup(html, "html.parser")
    cards = soup.select("main#measurements article.measurement")
    if not cards:
        raise ValueError(f"{source_file}: missing main#measurements measurement cards")

    return [
        {
            "source_file": source_file,
            "card_index": index,
            "record_id": field_attribute(card, "data-id"),
            "observed_at": field_attribute(card.select_one("time"), "datetime"),
            "group": field_text(card, ".group"),
            "x": field_text(card, ".x"),
            "y": field_text(card, ".y"),
        }
        for index, card in enumerate(cards, start=1)
    ]
