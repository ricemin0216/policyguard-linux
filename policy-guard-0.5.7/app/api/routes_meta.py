from fastapi import APIRouter

from app.core.registry import STRATEGY_TYPES, VULN_STRATEGY_MAP

router = APIRouter(prefix="/api/v1", tags=["meta"])


@router.get("/strategy-types")
def strategy_types() -> dict:
    return {
        "count": len(STRATEGY_TYPES),
        "types": STRATEGY_TYPES,
        "vuln_strategy_map": VULN_STRATEGY_MAP,
    }
