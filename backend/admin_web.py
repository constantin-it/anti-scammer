import base64
import hmac
import logging
from pathlib import Path
from aiohttp import web
from config import config
from database import (
    get_all_users_with_stats,
    get_user_full_dialog,
    get_admin_dashboard_stats,
    get_scam_cases_list,
    search_messages_db
)

logger = logging.getLogger(__name__)

FRONTEND_INDEX = Path(__file__).resolve().parent.parent / "frontend" / "index.html"


# Handlers
async def handle_index(request):
    return web.FileResponse(FRONTEND_INDEX)

async def handle_api_health(request):
    return web.json_response({"status": "ok"})

async def handle_api_stats(request):
    stats = await get_admin_dashboard_stats()
    return web.json_response(stats)

async def handle_api_users(request):
    users = await get_all_users_with_stats()
    return web.json_response(users)

async def handle_api_dialog(request):
    user_id_str = request.match_info.get("user_id", "")
    if not user_id_str.isdigit():
        return web.json_response({"error": "Invalid user_id"}, status=400)
    user_id = int(user_id_str)
    dialog = await get_user_full_dialog(user_id)
    return web.json_response(dialog)

async def handle_api_scams(request):
    scams = await get_scam_cases_list()
    return web.json_response(scams)

async def handle_api_search(request):
    query = request.query.get("q", "").strip()
    if not query:
        return web.json_response([])
    results = await search_messages_db(query)
    return web.json_response(results)

def _check_basic_auth(auth_header: str) -> bool:
    """Проверяет HTTP Basic Auth заголовок по настроенным логину и паролю."""
    if not auth_header or not auth_header.startswith("Basic "):
        return False
    try:
        decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
        username, password = decoded.split(":", 1)
    except Exception:
        return False

    expected_user = config.ADMIN_WEB_USER or "admin"
    expected_pass = config.ADMIN_WEB_PASSWORD
    return (
        hmac.compare_digest(username, expected_user)
        and hmac.compare_digest(password, expected_pass)
    )


@web.middleware
async def basic_auth_middleware(request: web.Request, handler):
    """Требует HTTP Basic Auth для всех маршрутов, кроме /api/health, если задан ADMIN_WEB_PASSWORD."""
    if request.path == "/api/health":
        return await handler(request)
    if config.ADMIN_WEB_PASSWORD:
        auth_header = request.headers.get("Authorization", "")
        if not _check_basic_auth(auth_header):
            return web.Response(
                status=401,
                text="Unauthorized",
                headers={"WWW-Authenticate": 'Basic realm="AntiScammer Admin"'},
            )
    return await handler(request)


def create_admin_app() -> web.Application:
    app = web.Application(middlewares=[basic_auth_middleware])
    app.router.add_get("/", handle_index)
    app.router.add_get("/api/health", handle_api_health)
    app.router.add_get("/api/stats", handle_api_stats)
    app.router.add_get("/api/users", handle_api_users)
    app.router.add_get("/api/dialog/{user_id}", handle_api_dialog)
    app.router.add_get("/api/scams", handle_api_scams)
    app.router.add_get("/api/search", handle_api_search)
    return app

async def run_admin_server(host: str = None, port: int = None):
    host = host or config.WEB_HOST
    port = port or config.WEB_PORT
    if host == "0.0.0.0" and not config.ADMIN_WEB_PASSWORD:
        logger.warning(
            "⚠️ Веб-панель запускается на 0.0.0.0 без пароля! "
            "Задайте ADMIN_WEB_PASSWORD в .env для защиты доступа."
        )
    app = create_admin_app()
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, host, port)
    await site.start()
    logger.info(f"🚀 Веб-интерфейс администратора успешно запущен на http://{host}:{port}")
    return runner

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    print(f"Запуск отдельной веб-панели на http://{config.WEB_HOST}:{config.WEB_PORT}")
    web.run_app(create_admin_app(), host=config.WEB_HOST, port=config.WEB_PORT)
