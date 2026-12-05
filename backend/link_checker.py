import re
import socket
import logging
from urllib.parse import urlparse
from pydantic import BaseModel, Field
from typing import Optional, List
from google.genai import types
from config import config

logger = logging.getLogger(__name__)

URL_REGEX = re.compile(
    r'(?:https?:\/\/|www\.)[a-zA-Z0-9.\-_]+(?:\.[a-zA-Z]{2,})(?::\d+)?(?:\/[^\s]*)?',
    re.IGNORECASE
)

# Известные легитимные домены для сверки с тайпсквоттингом и маскировкой
LEGIT_SERVICES = {
    "sberbank": ["sberbank.ru", "sber.ru", "online.sberbank.ru"],
    "tbank": ["tbank.ru", "tinkoff.ru"],
    "vtb": ["vtb.ru", "online.vtb.ru"],
    "gosuslugi": ["gosuslugi.ru"],
    "pochta": ["pochta.ru"],
    "avito": ["avito.ru"],
    "yandex": ["ya.ru", "yandex.ru", "market.yandex.ru"],
    "ozon": ["ozon.ru"],
    "wildberries": ["wildberries.ru", "wb.ru"],
    "telegram": ["t.me", "telegram.org"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "roblox": ["roblox.com"],
    "brawlstars": ["supercell.com", "brawlstars.com"]
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "rest", "buzz", "loan", "club"
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "secure", "update", "banking", "free-robux",
    "free-skins", "steam-trade", "bonus", "gift", "delivery", "pay", "oplata",
    "cabinet", "check", "sber", "tinkoff", "gosuslug", "avito-safe"
]

class LinkAnalysisResult(BaseModel):
    url: str = Field(description="Проверяемый URL-адрес")
    domain: str = Field(description="Доменное имя")
    is_phishing: bool = Field(description="Является ли ссылка фишинговой или опасной")
    risk_level: str = Field(description="Уровень риска: Низкий (Безопасно), Средний (Подозрительно), Высокий (Опасно), Критический (Фишинг)")
    impersonated_brand: Optional[str] = Field(default=None, description="Под какой известный бренд/сервис маскируется ссылка (Сбер, Госуслуги, Почта, Steam, Telegram и др.)")
    verdict: str = Field(description="Краткий вердикт простым языком")
    threat_factors: List[str] = Field(description="Факторы риска (тайпсквоттинг, фейковые домены, маскировка под бренд, сбор данных)")
    ip_address: Optional[str] = Field(default=None, description="IP-адрес сервера (если удалось разрешить DNS)")
    recommendations: List[str] = Field(description="Что делать пользователю прямо сейчас")

def extract_urls(text: str) -> List[str]:
    """Извлекает все веб-ссылки из текста."""
    if not text:
        return []
    matches = URL_REGEX.findall(text)
    urls = []
    for m in matches:
        if not m.startswith("http://") and not m.startswith("https://"):
            m = "https://" + m
        urls.append(m)
    return urls

def run_heuristics(url: str) -> dict:
    """Эвристический анализ структуры URL."""
    parsed = urlparse(url)
    domain = parsed.hostname or ""
    domain = domain.lower()

    flags = []
    impersonated = None

    # Проверка на IP-адрес вместо домена
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain):
        flags.append("Ссылка ведёт напрямую на IP-адрес сервера вместо доменного имени")

    # Проверка подозрительных TLD
    tld = domain.split(".")[-1] if "." in domain else ""
    if tld in SUSPICIOUS_TLDS:
        flags.append(f"Используется дешёвая/подозрительная доменная зона (.{tld}), часто применяемая для одноразового фишинга")

    # Проверка ключевых слов и маскировки под бренды
    for brand, legit_domains in LEGIT_SERVICES.items():
        if brand in domain and domain not in legit_domains:
            impersonated = brand
            flags.append(f"Имитация бренда '{brand}' на поддельном домене (настоящие адреса: {', '.join(legit_domains)})")

    # Подозрительные слова в домене
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in domain and not any(domain.endswith("." + ld) or domain == ld for lds in LEGIT_SERVICES.values() for ld in lds):
            flags.append(f"В домене используется слово-ловушка '{kw}'")
            break

    # Множество поддоменов
    if domain.count(".") > 3:
        flags.append("Аномальное количество поддоменов (часто используется для маскировки реального адреса)")

    # DNS проверка
    ip_addr = None
    try:
        ip_addr = socket.gethostbyname(domain)
    except Exception:
        flags.append("Домен не резолвится через DNS (сайт может быть недавно удалён или заблокирован)")

    return {
        "domain": domain,
        "flags": flags,
        "impersonated": impersonated,
        "ip": ip_addr
    }

async def analyze_link(url: str, ai_client, gemini_model: str, profile: str = "teen") -> LinkAnalysisResult:
    """Комплексная проверка ссылки: эвристики + нейросеть Gemini."""
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    heuristics = run_heuristics(url)
    domain = heuristics["domain"]
    heuristics_flags = "\n".join([f"- {f}" for f in heuristics["flags"]]) or "- Явных аномалий в синтаксисе домена не обнаружено"

    prompt = (
        f"Ты — специализированный сканер фишинга и вредоносных ссылок (Anti-Phishing Inspector).\n"
        f"Проанализируй URL-адрес на фишинг, тайпсквоттинг, кражу учетных записей или мошеннические сайты.\n\n"
        f"Проверяемый URL: {url}\n"
        f"Домен: {domain}\n"
        f"Результаты технического предсканирования:\n{heuristics_flags}\n"
        f"IP-адрес сервера: {heuristics['ip'] or 'Не определен'}\n"
        f"Предполагаемый бренд-мишень: {heuristics['impersonated'] or 'Не выявлен'}\n\n"
        f"Сформируй экспертный вердикт, понятный пользователю с профилем '{profile}'."
    )

    if not ai_client:
        is_bad = bool(heuristics["flags"])
        return LinkAnalysisResult(
            url=url,
            domain=domain,
            is_phishing=is_bad,
            risk_level="Высокий" if is_bad else "Низкий",
            impersonated_brand=heuristics["impersonated"],
            verdict="Обнаружены тревожные технические признаки поддельного адреса." if is_bad else "Ссылка синтаксически корректна.",
            threat_factors=heuristics["flags"] or ["Специфических технических угроз не выявлено"],
            ip_address=heuristics["ip"],
            recommendations=["Не переходите по ссылке и не вводите пароли/СМС-коды." if is_bad else "Проявляйте осторожность."]
        )

    try:
        response = ai_client.models.generate_content(
            model=gemini_model,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=LinkAnalysisResult,
                temperature=0.1,
            )
        )
        return LinkAnalysisResult.model_validate_json(response.text)
    except Exception as e:
        logger.exception(f"Ошибка проверки ссылки в Gemini: {e}")
        is_bad = bool(heuristics["flags"])
        return LinkAnalysisResult(
            url=url,
            domain=domain,
            is_phishing=is_bad,
            risk_level="Высокий (эвристика)" if is_bad else "Средний",
            impersonated_brand=heuristics["impersonated"],
            verdict=f"Анализ проведён по техническим маркерам: {'Обнаружена имитация известного сервиса' if is_bad else 'Подозрительных признаков мало'}.",
            threat_factors=heuristics["flags"] or ["Особых аномалий не найдено"],
            ip_address=heuristics["ip"],
            recommendations=["Никогда не вводите данные карт или коды из СМС на сторонних сайтах."]
        )
