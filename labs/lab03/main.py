"""Головний модуль FastAPI-застосунку."""

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from config import DOMAIN_DESCRIPTION, DOMAIN_TITLE, THRESHOLD_VALUE, VALUE_UNIT
from database import initialize_database
from routers import categories, records

STUDENT_INFO = {
    "student_name": "Мартинюк Софія",
    "group_name": "КБ-209",
    "variant_number": 12,
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title=DOMAIN_TITLE,
    description=f"{DOMAIN_DESCRIPTION}. Одиниця вимірювання: {VALUE_UNIT}, Поріг: {THRESHOLD_VALUE}%.",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/docs")


@app.get("/ping", tags=["Service"])
def ping():
    return {"status": "ok"}


@app.get("/student", tags=["Service"])
def student():
    return {
        "student_name": STUDENT_INFO.get("student_name", "Мартинюк Софія"),
        "group_name": STUDENT_INFO.get("group_name", "КБ-209"),
        "variant_number": STUDENT_INFO.get("variant_number", 12),
    }
