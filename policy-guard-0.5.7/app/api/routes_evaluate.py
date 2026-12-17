from fastapi import APIRouter

from app.core.evaluator import run_evaluation

router = APIRouter(prefix="/api/v1", tags=["evaluate"])


@router.post("/evaluate")
def evaluate() -> dict:
    return run_evaluation()
