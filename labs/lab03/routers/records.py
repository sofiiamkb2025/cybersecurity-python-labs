"""Маршрути для роботи із записами вимірювань."""

from contextlib import closing
from typing import Literal
from fastapi import APIRouter, HTTPException, Query, status
from database import get_connection
import repository as repo
from schemas import RecordCreate, RecordRead, RecordReplace

router = APIRouter(prefix="/records", tags=["Records"])


@router.get("", response_model=list[RecordRead])
def get_records(
    category_id: int | None = Query(None, gt=0),
    status: Literal["new", "in_progress", "done"] | None = Query(None),
    min_value: float | None = Query(None, ge=0.0, le=100.0),
    q: str | None = Query(None, min_length=1, max_length=120),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    with closing(get_connection()) as conn:
        return repo.get_records_filtered(
            conn, category_id, status, min_value, q, limit, offset
        )


@router.get("/{record_id}", response_model=RecordRead)
def get_record(record_id: int):
    if record_id <= 0:
        raise HTTPException(status_code=422, detail="record_id має бути додатним.")
    with closing(get_connection()) as conn:
        try:
            return repo.get_record_by_id(conn, record_id)
        except repo.EntityNotFoundError as e:
            raise HTTPException(status_code=404, detail=str(e)) from e


@router.post("", response_model=RecordRead, status_code=status.HTTP_201_CREATED)
def create_record(payload: RecordCreate):
    with closing(get_connection()) as conn:
        try:
            return repo.create_record(conn, payload.model_dump())
        except repo.EntityNotFoundError as e:
            raise HTTPException(status_code=404, detail=str(e)) from e
        except repo.ConflictError as e:
            raise HTTPException(status_code=409, detail=str(e)) from e


@router.post(
    "/bulk", response_model=list[RecordRead], status_code=status.HTTP_201_CREATED
)
def bulk_create_records(payload: list[RecordCreate]):
    if not 1 <= len(payload) <= 100:
        raise HTTPException(
            status_code=422, detail="Кількість елементів пакета має бути від 1 до 100."
        )
    records_data = [item.model_dump() for item in payload]
    with closing(get_connection()) as conn:
        try:
            return repo.bulk_create_records(conn, records_data)
        except repo.EntityNotFoundError as e:
            raise HTTPException(status_code=404, detail=str(e)) from e
        except repo.ConflictError as e:
            raise HTTPException(status_code=409, detail=str(e)) from e


@router.put("/{record_id}", response_model=RecordRead)
def replace_record(record_id: int, payload: RecordReplace):
    if record_id <= 0:
        raise HTTPException(status_code=422, detail="record_id має бути додатним.")
    with closing(get_connection()) as conn:
        try:
            return repo.replace_record(conn, record_id, payload.model_dump())
        except repo.EntityNotFoundError as e:
            raise HTTPException(status_code=404, detail=str(e)) from e
        except repo.ConflictError as e:
            raise HTTPException(status_code=409, detail=str(e)) from e


@router.delete("/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_record(record_id: int):
    if record_id <= 0:
        raise HTTPException(status_code=422, detail="record_id має бути додатним.")
    with closing(get_connection()) as conn:
        try:
            repo.delete_record(conn, record_id)
        except repo.EntityNotFoundError as e:
            raise HTTPException(status_code=404, detail=str(e)) from e
