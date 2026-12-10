"""Маршрути для роботи з категоріями."""

from contextlib import closing
from fastapi import APIRouter, HTTPException, status
from database import get_connection
import repository as repo
from schemas import CategoryCreate, CategoryRead

router = APIRouter(prefix="/categories", tags=["Categories"])


@router.get("", response_model=list[CategoryRead])
def get_categories():
    with closing(get_connection()) as conn:
        return repo.get_all_categories(conn)


@router.post("", response_model=CategoryRead, status_code=status.HTTP_201_CREATED)
def create_category(payload: CategoryCreate):
    with closing(get_connection()) as conn:
        try:
            return repo.create_category(conn, payload.name)
        except repo.ConflictError as e:
            raise HTTPException(status_code=409, detail=str(e)) from e


@router.delete("/{category_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_category(category_id: int):
    if category_id <= 0:
        raise HTTPException(
            status_code=422, detail="category_id має бути додатним цілим числом."
        )
    with closing(get_connection()) as conn:
        try:
            repo.delete_category(conn, category_id)
        except repo.EntityNotFoundError as e:
            raise HTTPException(status_code=404, detail=str(e)) from e
        except repo.ConflictError as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
