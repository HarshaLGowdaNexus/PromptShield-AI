import os
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates
from starlette.responses import HTMLResponse, Response

from app.api.health import router as health_router
from app.target import target_router
from app.shield.router import router as shield_router

app = FastAPI(
    title="PromptShield AI",
    description="AI Security Testing Platform for Prompt Injection, Data Poisoning and LLM Vulnerabilities",
    version="0.1.0",
)

# Enable CORS for local testing and dashboard UI
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include core health check router
app.include_router(health_router)

# Include target vulnerable application router
app.include_router(target_router)

# Include security scanner and evidence recording router (T12)
app.include_router(shield_router)

# Setup templates and static directory
templates_dir = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(templates_dir))

static_dir = Path(__file__).parent / "static"
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


@app.get("/", response_class=HTMLResponse)
async def dashboard_root(request: Request):
    """Serve the PromptShield AI Web Dashboard (Decision D10 / Task T15)."""
    return templates.TemplateResponse(request=request, name="dashboard.html")


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    """Return 204 No Content for browser favicon requests to prevent 404 logs."""
    return Response(status_code=204)


@app.get("/api/info")
async def platform_info():
    """Programmatic API info endpoint."""
    return {
        "app": "PromptShield-AI",
        "description": "AI Security Testing Platform (Prototype)",
        "docs_url": "/docs",
        "health_check": "/api/health",
        "dashboard_url": "/"
    }


if __name__ == "__main__":
    import uvicorn
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("app.main:app", host=host, port=port, reload=True)
