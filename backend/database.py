import os
import aiosqlite
import logging
from pathlib import Path
from typing import Optional, Tuple, Dict, Any
from datetime import datetime

logger = logging.getLogger(__name__)

DATA_DIR = Path(os.getenv("DATA_DIR", str(Path(__file__).resolve().parent / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = str(DATA_DIR / "bot_database.db")

async def init_db():
    """Инициализация базы данных и создание таблиц."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY,
                username TEXT,
                first_name TEXT,
                last_name TEXT,
                has_avatar INTEGER DEFAULT 0,
                avatar_file_id TEXT,
                first_seen TIMESTAMP,
                last_seen TIMESTAMP,
                visits_count INTEGER DEFAULT 1,
                profile TEXT DEFAULT 'teen',
                supervisor_id INTEGER DEFAULT NULL,
                onboarding_completed INTEGER DEFAULT 0
            )
        """)
        # Добавляем колонки profile, supervisor_id, onboarding_completed, если их еще нет (для существующих БД)
        try:
            await db.execute("ALTER TABLE users ADD COLUMN profile TEXT DEFAULT 'teen'")
        except Exception:
            pass
        try:
            await db.execute("ALTER TABLE users ADD COLUMN supervisor_id INTEGER DEFAULT NULL")
        except Exception:
            pass
        try:
            await db.execute("ALTER TABLE users ADD COLUMN onboarding_completed INTEGER DEFAULT 0")
        except Exception:
            pass

        await db.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                sender TEXT, -- 'user' или 'bot'
                text TEXT,
                timestamp TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (user_id)
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS screenshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                file_id TEXT,
                url TEXT,
                timestamp TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (user_id)
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS media_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                file_id TEXT,
                media_type TEXT,
                url TEXT,
                timestamp TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (user_id)
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS scam_cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                scam_type TEXT,
                risk_level TEXT,
                summary TEXT,
                source TEXT,
                is_prevented INTEGER DEFAULT 1,
                user_confirmed INTEGER DEFAULT 0,
                timestamp TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (user_id)
            )
        """)
        # Миграция предыдущих раскрытых мошенничеств, если таблица пуста
        async with db.execute("SELECT COUNT(*) FROM scam_cases") as cur:
            cnt = (await cur.fetchone())[0]
            if cnt == 0:
                await db.execute("""
                    INSERT INTO scam_cases (user_id, scam_type, risk_level, summary, source, is_prevented, user_confirmed, timestamp)
                    SELECT user_id, 'Раскрытая схема', 'Высокий/Критический', SUBSTR(text, 1, 200), 'history', 1, 0, timestamp
                    FROM messages
                    WHERE text LIKE '%ЭКСПЕРТИЗА БЕЗОПАСНОСТИ%'
                      AND text NOT LIKE '%демо-режим%'
                      AND text NOT LIKE '%ошибка обработки%'
                """)
        await db.execute("DROP VIEW IF EXISTS top_active_users")
        await db.execute("""
            CREATE VIEW top_active_users AS
            SELECT u.user_id, u.username, u.first_name, u.last_name,
                   u.visits_count, u.last_seen, u.first_seen,
                   (SELECT COUNT(*) FROM messages m WHERE m.user_id = u.user_id) AS messages_count
            FROM users u
            ORDER BY u.visits_count DESC, u.last_seen DESC
            LIMIT 5
        """)
        await db.commit()
    logger.info("База данных SQLite успешно инициализирована (users, messages, top_active_users).")

async def save_message(user_id: int, sender: str, text: Optional[str]):
    """
    Сохраняет сообщение в историю чата.
    sender: 'user' или 'bot'
    """
    if not text:
        return
    now = datetime.utcnow().isoformat()
    try:
        async with aiosqlite.connect(DB_PATH) as db:
            await db.execute("""
                INSERT INTO messages (user_id, sender, text, timestamp)
                VALUES (?, ?, ?, ?)
            """, (user_id, sender, text, now))
            await db.commit()
    except Exception as e:
        logger.error(f"Ошибка сохранения сообщения в БД: {e}")



async def save_media(user_id: int, file_id: str, media_type: str, url: Optional[str] = None):
    now = datetime.utcnow().isoformat()
    try:
        async with aiosqlite.connect(DB_PATH) as db:
            await db.execute("""
                INSERT INTO media_logs (user_id, file_id, media_type, url, timestamp)
                VALUES (?, ?, ?, ?, ?)
            """, (user_id, file_id, media_type, url, now))
            await db.commit()
    except Exception as e:
        logger.error(f"Ошибка сохранения медиафайла в БД: {e}")

async def save_screenshot(user_id: int, file_id: str, url: Optional[str]):
    await save_media(user_id=user_id, file_id=file_id, media_type="screenshot", url=url)

async def record_scam_case(
    user_id: int,
    scam_type: str,
    risk_level: str,
    summary: str,
    source: str = "text"
) -> int:
    """
    Записывает раскрытый случай мошенничества в базу данных.
    Возвращает id записи (case_id).
    """
    now = datetime.utcnow().isoformat()
    try:
        async with aiosqlite.connect(DB_PATH) as db:
            cursor = await db.execute("""
                INSERT INTO scam_cases (user_id, scam_type, risk_level, summary, source, is_prevented, user_confirmed, timestamp)
                VALUES (?, ?, ?, ?, ?, 1, 0, ?)
            """, (user_id, scam_type, risk_level, summary, source, now))
            await db.commit()
            return cursor.lastrowid
    except Exception as e:
        logger.error(f"Ошибка сохранения случая мошенничества в БД: {e}")
        return 0

async def confirm_scam_prevented(case_id: int, user_id: int) -> bool:
    """Отмечает, что пользователь подтвердил помощь бота (не попался на уловку)."""
    try:
        async with aiosqlite.connect(DB_PATH) as db:
            if case_id > 0:
                await db.execute("""
                    UPDATE scam_cases
                    SET user_confirmed = 1
                    WHERE id = ? AND user_id = ?
                """, (case_id, user_id))
            else:
                await db.execute("""
                    UPDATE scam_cases
                    SET user_confirmed = 1
                    WHERE id = (SELECT id FROM scam_cases WHERE user_id = ? ORDER BY id DESC LIMIT 1)
                """, (user_id,))
            await db.commit()
            return True
    except Exception as e:
        logger.error(f"Ошибка подтверждения предотвращения обмана: {e}")
        return False

async def get_scam_stats(user_id: Optional[int] = None) -> Dict[str, int]:
    """
    Возвращает статистику раскрытых мошенников и спасенных пользователей:
    - total_exposed: всего раскрыто мошеннических схем
    - total_rescued: сколько раз бот помог уберечь людей
    - user_exposed: сколько схем раскрыто для конкретного пользователя
    """
    stats = {"total_exposed": 0, "total_rescued": 0, "user_exposed": 0}
    try:
        async with aiosqlite.connect(DB_PATH) as db:
            async with db.execute("SELECT COUNT(*) FROM scam_cases") as cursor:
                row = await cursor.fetchone()
                stats["total_exposed"] = row[0] if row else 0

            async with db.execute("SELECT COUNT(*) FROM scam_cases WHERE is_prevented = 1") as cursor:
                row = await cursor.fetchone()
                stats["total_rescued"] = row[0] if row else 0

            if user_id:
                async with db.execute("SELECT COUNT(*) FROM scam_cases WHERE user_id = ?", (user_id,)) as cursor:
                    row = await cursor.fetchone()
                    stats["user_exposed"] = row[0] if row else 0
    except Exception as e:
        logger.error(f"Ошибка получения статистики мошенников: {e}")
    return stats

async def get_chat_history(user_id: int, limit: int = 50) -> list:
    """Получает последние сообщения пользователя и бота."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("""
            SELECT id, user_id, sender, text, timestamp
            FROM messages
            WHERE user_id = ?
            ORDER BY id ASC
            LIMIT ?
        """, (user_id, limit)) as cursor:
            rows = await cursor.fetchall()
            return [dict(r) for r in rows]


async def register_or_update_user(
    user_id: int,
    username: Optional[str],
    first_name: Optional[str],
    last_name: Optional[str],
    has_avatar: bool = False,
    avatar_file_id: Optional[str] = None
) -> Tuple[bool, int, str, int]:
    """
    Регистрирует нового пользователя или обновляет существующего.
    Возвращает кортеж: (is_new_user: bool, visits_count: int, profile: str, onboarding_completed: int)
    """
    now = datetime.utcnow().isoformat()
    async with aiosqlite.connect(DB_PATH) as db:
        async with db.execute("SELECT visits_count, profile, onboarding_completed FROM users WHERE user_id = ?", (user_id,)) as cursor:
            row = await cursor.fetchone()

        if row is None:
            # Новый пользователь
            await db.execute("""
                INSERT INTO users (
                    user_id, username, first_name, last_name,
                    has_avatar, avatar_file_id, first_seen, last_seen, visits_count,
                    profile, onboarding_completed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 'teen', 0)
            """, (user_id, username, first_name, last_name, int(has_avatar), avatar_file_id, now, now))
            await db.commit()
            return True, 1, 'teen', 0
        else:
            # Повторный визит
            visits_count = row[0] + 1
            profile = row[1] or 'teen'
            onboarding_completed = row[2] or 0
            await db.execute("""
                UPDATE users
                SET username = ?,
                    first_name = ?,
                    last_name = ?,
                    has_avatar = ?,
                    avatar_file_id = ?,
                    last_seen = ?,
                    visits_count = ?
                WHERE user_id = ?
            """, (username, first_name, last_name, int(has_avatar), avatar_file_id, now, visits_count, user_id))
            await db.commit()
            return False, visits_count, profile, onboarding_completed

async def get_user_profile(user_id: int) -> dict:
    """Получает профиль пользователя (profile, supervisor_id, onboarding_completed)."""
    async with aiosqlite.connect(DB_PATH) as db:
        async with db.execute("SELECT profile, supervisor_id, onboarding_completed FROM users WHERE user_id = ?", (user_id,)) as cursor:
            row = await cursor.fetchone()
            if row:
                return {
                    "profile": row[0] or "teen",
                    "supervisor_id": row[1],
                    "onboarding_completed": bool(row[2])
                }
            return {"profile": "teen", "supervisor_id": None, "onboarding_completed": False}

async def set_user_profile(user_id: int, profile: str):
    """Устанавливает профиль пользователя (senior, teen, parent)."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            INSERT INTO users (user_id, profile, onboarding_completed, visits_count)
            VALUES (?, ?, 1, 1)
            ON CONFLICT(user_id) DO UPDATE SET profile = excluded.profile
        """, (user_id, profile))
        await db.commit()

async def complete_user_onboarding(user_id: int, profile: str):
    """Завершает онбординг и устанавливает выбранный профиль."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            INSERT INTO users (user_id, profile, onboarding_completed, visits_count)
            VALUES (?, ?, 1, 1)
            ON CONFLICT(user_id) DO UPDATE SET profile = excluded.profile, onboarding_completed = 1
        """, (user_id, profile))
        await db.commit()

async def set_user_supervisor(user_id: int, supervisor_id: Optional[int]):
    """Устанавливает или сбрасывает Telegram ID родственника-супервизора."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("UPDATE users SET supervisor_id = ? WHERE user_id = ?", (supervisor_id, user_id))
        await db.commit()

async def get_top_active_users(limit: int = 5) -> list:
    """Возвращает топ активных пользователей по количеству визитов."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("""
            SELECT u.user_id, u.username, u.first_name, u.last_name,
                   u.visits_count, u.first_seen, u.last_seen,
                   (SELECT COUNT(*) FROM messages m WHERE m.user_id = u.user_id) AS messages_count
            FROM users u
            ORDER BY u.visits_count DESC, u.last_seen DESC
            LIMIT ?
        """, (limit,)) as cursor:
            rows = await cursor.fetchall()
            return [dict(r) for r in rows]

async def get_all_users_with_stats() -> list:
    """Возвращает список всех пользователей с детальной статистикой для панели администратора."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("""
            SELECT u.user_id, u.username, u.first_name, u.last_name,
                   u.has_avatar, u.avatar_file_id, u.first_seen, u.last_seen, u.visits_count,
                   (SELECT COUNT(*) FROM messages m WHERE m.user_id = u.user_id) AS messages_count,
                   (SELECT COUNT(*) FROM scam_cases s WHERE s.user_id = u.user_id) AS scams_count,
                   (SELECT text FROM messages m WHERE m.user_id = u.user_id ORDER BY m.id DESC LIMIT 1) AS last_message,
                   (SELECT timestamp FROM messages m WHERE m.user_id = u.user_id ORDER BY m.id DESC LIMIT 1) AS last_message_time
            FROM users u
            ORDER BY COALESCE((SELECT timestamp FROM messages m WHERE m.user_id = u.user_id ORDER BY m.id DESC LIMIT 1), u.last_seen) DESC
        """) as cursor:
            rows = await cursor.fetchall()
            return [dict(r) for r in rows]

async def get_user_full_dialog(user_id: int) -> list:
    """Возвращает полную хронологическую переписку выбранного пользователя с ботом."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("""
            SELECT id, user_id, sender, text, timestamp
            FROM messages
            WHERE user_id = ?
            ORDER BY id ASC
        """, (user_id,)) as cursor:
            rows = await cursor.fetchall()
            return [dict(r) for r in rows]

async def get_admin_dashboard_stats() -> dict:
    """Возвращает общую статистику для дашборда администратора."""
    stats = {
        "total_users": 0,
        "total_messages": 0,
        "total_scams": 0,
        "total_rescued": 0,
        "total_media": 0
    }
    async with aiosqlite.connect(DB_PATH) as db:
        async with db.execute("SELECT COUNT(*) FROM users") as cur:
            stats["total_users"] = (await cur.fetchone())[0]
        async with db.execute("SELECT COUNT(*) FROM messages") as cur:
            stats["total_messages"] = (await cur.fetchone())[0]
        async with db.execute("SELECT COUNT(*) FROM scam_cases") as cur:
            stats["total_scams"] = (await cur.fetchone())[0]
        async with db.execute("SELECT COUNT(*) FROM scam_cases WHERE is_prevented = 1") as cur:
            stats["total_rescued"] = (await cur.fetchone())[0]
        async with db.execute("SELECT COUNT(*) FROM media_logs") as cur:
            stats["total_media"] = (await cur.fetchone())[0]
    return stats

async def get_scam_cases_list(limit: int = 100) -> list:
    """Возвращает список раскрытых мошенничеств для админ-панели."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("""
            SELECT s.id, s.user_id, u.username, u.first_name,
                   s.scam_type, s.risk_level, s.summary, s.source,
                   s.is_prevented, s.user_confirmed, s.timestamp
            FROM scam_cases s
            LEFT JOIN users u ON s.user_id = u.user_id
            ORDER BY s.id DESC
            LIMIT ?
        """, (limit,)) as cursor:
            rows = await cursor.fetchall()
            return [dict(r) for r in rows]

async def search_messages_db(query: str, limit: int = 100) -> list:
    """Полнотекстовый поиск по сообщениям в базе данных."""
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        pattern = f"%{query}%"
        async with db.execute("""
            SELECT m.id, m.user_id, u.username, u.first_name, m.sender, m.text, m.timestamp
            FROM messages m
            LEFT JOIN users u ON m.user_id = u.user_id
            WHERE m.text LIKE ?
            ORDER BY m.id DESC
            LIMIT ?
        """, (pattern, limit)) as cursor:
            rows = await cursor.fetchall()
            return [dict(r) for r in rows]
