import logging, os
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from config import settings
from api import router as api_router
from database import init_db, close_db

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info('Starting Trinetra...')
    try:
        await init_db()
    except Exception as e:
        logger.warning(f'DB init skipped: {e}')
    try:
        from models import ModelManager
        mm = ModelManager(settings.MODEL_DIR)
        if mm.load_all():
            logger.info('ML models loaded successfully')
        else:
            logger.info('No pre-trained models found. Train via /api/train')
    except Exception as e:
        logger.warning(f'Model load skipped: {e}')
    logger.info(f'Trinetra v{settings.APP_VERSION} started on http://localhost:8000')
    yield
    logger.info('Shutting down Trinetra...')
    await close_db()


app = FastAPI(
    title='Trinetra',
    description='AI-Based Intrusion Detection System with MITRE ATT&CK mapping',
    version=settings.APP_VERSION,
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=['*'],
    allow_credentials=True,
    allow_methods=['*'],
    allow_headers=['*'],
)

static_dir = os.path.join(os.path.dirname(__file__), 'static')
if os.path.isdir(static_dir):
    app.mount('/static', StaticFiles(directory=static_dir), name='static')

app.include_router(api_router)


@app.get('/', include_in_schema=False)
async def serve_dashboard():
    index_path = os.path.join(static_dir, 'index.html')
    return FileResponse(index_path) if os.path.isfile(index_path) else {'message': 'API running. See /docs'}


@app.get('/docs-info')
async def docs_info():
    return {'swagger': '/docs', 'redoc': '/redoc', 'openapi': '/openapi.json'}


if __name__ == '__main__':
    import uvicorn
    uvicorn.run('main:app', host='0.0.0.0', port=8000, reload=settings.DEBUG)
