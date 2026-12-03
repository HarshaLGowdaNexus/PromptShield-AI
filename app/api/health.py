from fastapi import APIRouter

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health")
async def health_check():
    """Health check endpoint proving the environment and FastAPI server are running."""
    return {
        "status": "ok",
        "app": "PromptShield-AI",
        "version": "0.1.0"
    }
