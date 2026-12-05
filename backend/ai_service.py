import logging
from typing import Optional
from pydantic import BaseModel, Field
from google import genai
from google.genai import types
from config import config

logger = logging.getLogger(__name__)

class ClarificationDecision(BaseModel):
    needs_clarification: bool = Field(description="Нужно ли задать уточняющие вопросы для точной оценки риска и формирования персонального плана действий")
    preliminary_scam_type: str = Field(description="Предварительно определенный тип схемы (например: 'Фишинг/Поддельная доставка', 'Звонок от имени банка', 'Скины/Игровая валюта', 'Дропперство')")
    questions: list[str] = Field(description="1-2 кратких, конкретных уточняющих вопроса к пользователю (например: 'Вы ждали эту посылку?', 'Вы уже открывали ссылку или вводили код из СМС?')")
    quick_options: list[str] = Field(description="2-4 коротких готовых варианта ответа для инлайн-кнопок (например: ['Да, открывал', 'Нет, ничего не делал', 'Ждал посылку', 'Не ждал'])")

class FinalPlanResult(BaseModel):
    is_scam: bool = Field(description="Является ли ситуация мошенничеством")
    risk_level: str = Field(description="Уровень риска: Низкий (Безопасно), Средний (Подозрительно), Высокий (Опасно), Критический (Мошенничество/Угроза УК)")
    scam_type: str = Field(description="Итоговая категория мошеннической схемы")
    summary: str = Field(description="Персональный вердикт с учётом ответов пользователя")
    user_status_evaluation: str = Field(description="Оценка текущего положения пользователя (например: 'Успели вовремя остановить', 'Данные скомпрометированы, требуется экстренная блокировка')")
    red_flags: list[str] = Field(description="Конкретные тревожные маркеры, выявленные в ходе анализа")
    legal_warning: Optional[str] = Field(default=None, description="Юридические риски (уголовные статьи, ответственность)")
    recommendations: list[str] = Field(description="Пошаговый персональный план действий: что делать ПРЯМО СЕЙЧАС (1-2-3)")

class ScamAnalysisResult(BaseModel):
    is_scam: bool = Field(description="Является ли сообщение мошенническим или крайне подозрительным")
    risk_level: str = Field(description="Уровень риска: Низкий (Безопасно), Средний (Подозрительно), Высокий (Опасно), Критический (Мошенничество/Угроза УК)")
    scam_type: str = Field(description="Категория/тип схемы: 'Дропперство / Финансирование экстремизма', 'Покупка игровой валюты / Фишинг', 'Звонок службы безопасности/ФСБ', 'Фейковая работа/инвестиции', 'Бытовой перевод', 'Другое'")
    summary: str = Field(description="Краткий вердикт в 1-2 предложениях простым языком")
    transcription: Optional[str] = Field(default=None, description="Текстовая расшифровка голосового сообщения или аудиодорожки видео (что было сказано)")
    visual_details: Optional[str] = Field(default=None, description="Краткое описание того, что видно на видео или изображении")
    red_flags: list[str] = Field(description="Список тревожных звоночков и признаков манипуляции")
    legal_warning: Optional[str] = Field(default=None, description="Предупреждение об уголовной/юридической ответственности, если схема связана с дропперством, переводами по чужим реквизитам или финансированием запрещенной деятельности")
    recommendations: list[str] = Field(description="Четкие инструкции для пользователя: что делать прямо сейчас")

SYSTEM_INSTRUCTION = """Ты — ведущий эксперт по кибербезопасности, противодействию мошенничеству (Anti-Fraud) и цифровой гигиене.
Твоя задача — анализировать подозрительные входящие сообщения, скриншоты, предложения незнакомцев в мессенджерах/соцсетях и определять признаки мошенничества и криминала.

Особое внимание уделяй схемам:
1. **Дропперство и «серые» переводы денег:**
   - Покупка игровой валюты (Robux, Brawl Stars, CS:GO, Telegram Stars) или крипты, где просят перевести деньги на сторонний номер телефона/карту физлица.
   - Просьбы «принять деньги и переслать дальше за процент».
   - ВНИМАНИЕ: Деньги могут идти на счета террористических/экстремистских организаций, спонсирование противоправной деятельности или обналичивание украденных средств. В таких случаях пользователь рискует стать соучастником уголовного преступления (ст. 205.1 УК РФ, ст. 174 УК РФ и др.)!
2. **Социальная инженерия:**
   - Срочность, давление («прямо сейчас, иначе заблокируют/сгорит скидка»), секретность («никому не говори»), угрозы («звонок из ФСБ/МВД/ЦБ»).
3. **Фишинг и поддельные ссылки:**
   - Поддельные сайты платежей, фейковые гарант-сервисы, формы ввода SMS-кодов или данных карты (CVC/CVV).

Отвечай честно, структурированно, без паники, но с четким предупреждением о последствиях.
"""

PROFILE_INSTRUCTIONS = {
    "senior": """
ПРОФИЛЬ ПОЛЬЗОВАТЕЛЯ: «ПОЖИЛОЙ ЧЕЛОВЕК / СТАРШЕЕ ПОКОЛЕНИЕ»
- Пиши на предельно простом, заботливом и понятном человеческом языке, как если бы ты объяснял своей бабушке или дедушке.
- КАТЕГОРИЧЕСКИ ИЗБЕГАЙ англицизмов и сложной IT-терминологии: слова вроде «фишинг», «2FA», «двухфакторка», «малварь», «OAuth», «бэкенд» ЗАМЕНЯЙ на понятные образы: «поддельный сайт-ловушка», «секретный код подтверждения из СМС», «компьютерный вирус-вор».
- Применяй НИЗКИЙ ПОРОГ ТРЕВОГИ: если есть хотя бы малейшее сомнение — объявляй ситуацию опасной (лучше перестраховаться).
- В поле 'summary': сразу дай чёткий, успокаивающий, но бескомпромиссный ответ простыми словами (например: «Это мошенники, которые пытаются выманить ваши пенсионные накопления. Ни в коем случае не отвечайте»).
- В поле 'recommendations': дай строгую пошаговую инструкцию из 2-3 пунктов, ЧТО КАТЕГОРИЧЕСКИ НЕЛЬЗЯ ДЕЛАТЬ:
  1. Не нажимать ни на какие синие надписи (ссылки).
  2. Никому не диктовать цифры из СМС.
  3. Не переводить деньги. Срочно перезвонить родственнику или детям и посоветоваться.
""",
    "teen": """
ПРОФИЛЬ ПОЛЬЗОВАТЕЛЯ: «ПОДРОСТОК / МОЛОДЁЖЬ»
- Общайся динамично, на современном и понятном молодёжи языке, без душных нотаций и бюрократизма.
- Фокусируйся на молодёжных схемах:
  * Покупка игровой валюты (Robux, Brawl Stars, CS:GO, StandOff 2, Steam, Telegram Stars) со скидкой через «левые» переводы.
  * Фейковые раздачи (гивы), розыгрыши скинов, кража Telegram-аккаунта через голосования/подарки Telegram Premium.
  * «Лёгкий заработок в интернете»: перевод чужих денег за процент (дропперство), пересылка посылок, приём СМС. Чётко объясни, что за это наступает реальная уголовная ответственность по статьям 159, 174 и 205.1 УК РФ («легкие деньги» превратятся в судимость).
- В поле 'recommendations': конкретные технические советы по защите аккаунтов (облачный пароль в Telegram, завершение чужих сессий, покупка валюты только в официальных сторах).
""",
    "parent": """
ПРОФИЛЬ ПОЛЬЗОВАТЕЛЯ: «РОДИТЕЛЬ / СЕМЕЙНАЯ БЕЗОПАСНОСТЬ»
- Фокусируйся на рисках для всей семьи и детей:
  * Сообщения от имени школьных родительских чатов, кружков, секций, репетиторов, фейковые сборы на подарки/экскурсии.
  * Фейковые уведомления о пособиях, выплатах, штрафах, компенсациях и письмах с Госуслуг.
  * Угрозы вовлечения ребёнка в дропперство или кражу аккаунтов.
- В поле 'recommendations':
  1. Конкретные действия по проверке (позвонить классруку, проверить личный кабинет официального портала).
  2. Готовая подсказка: «КАК СПОКОЙНО ОБЪЯСНИТЬ ЭТО РЕБЁНКУ/ПОЖИЛОМУ РОДСТВЕННИКУ» без криков и обвинений, чтобы предотвратить повторение ситуации в будущем.
"""
}

class AIService:
    def __init__(self):
        self.client = None
        if config.GEMINI_API_KEY:
            try:
                self.client = genai.Client(api_key=config.GEMINI_API_KEY)
            except Exception as e:
                logger.error(f"Ошибка инициализации Gemini клиента: {e}")

    def is_configured(self) -> bool:
        return bool(self.client and config.GEMINI_API_KEY)

    async def assess_clarification(self, input_text: str, profile: str = "teen", image_bytes: Optional[bytes] = None, mime_type: str = "image/jpeg") -> ClarificationDecision:
        """
        Шаг 1 агентного цикла:
        Оценивает ситуацию, определяет предварительный тип схемы и формулирует 1-2 критических вопроса
        (переходил ли по ссылке, вводил ли данные/СМС, ждал ли посылку/звонок).
        """
        if not self.is_configured():
            return ClarificationDecision(
                needs_clarification=True,
                preliminary_scam_type="Подозрительное обращение",
                questions=[
                    "Вы уже переходили по ссылкам из этого сообщения или сообщали кому-то код из СМС?",
                    "Знаком ли вам лично отправитель этого предложения?"
                ],
                quick_options=["Ничего не делал", "Перешёл по ссылке", "Сообщил код/данные", "Собеседник незнаком"]
            )

        try:
            prompt = (
                f"Ты — ведущий агент кибербезопасности. Пользователь прислал подозрительное сообщение или скриншот.\n"
                f"Твоя задача сейчас — НЕ выдавать финальный вердикт, а определить: ЧЕГО ТЕБЕ НЕ ХВАТАЕТ для выдачи ТОЧНОГО И БЕЗОПАСНОГО пошагового плана действий.\n"
                f"Сформулируй ровно 1 или 2 конкретных, критически важных уточняющих вопроса к пользователю "
                f"(например: совершил ли он уже действие: вводил ли номер карты, диктовал ли код из СМС, ждал ли посылку/сообщение от банка/Госуслуг, знакомы ли лично с отправителем).\n"
                f"Также сгенерируй 2-4 коротких готовых варианта ответа для быстрых кнопок в мессенджере (quick_options).\n\n"
                f"Входящее сообщение/контекст: \"\"\"\n{input_text}\n\"\"\""
            )

            contents = []
            if image_bytes:
                contents.append(types.Part.from_bytes(data=image_bytes, mime_type=mime_type))
            contents.append(prompt)

            response = self.client.models.generate_content(
                model=config.GEMINI_MODEL,
                contents=contents,
                config=types.GenerateContentConfig(
                    system_instruction=self._build_system_instruction(profile),
                    response_mime_type="application/json",
                    response_schema=ClarificationDecision,
                    temperature=0.2,
                )
            )
            return ClarificationDecision.model_validate_json(response.text)
        except Exception as e:
            logger.exception("Ошибка при вызове assess_clarification")
            return ClarificationDecision(
                needs_clarification=True,
                preliminary_scam_type="Подозрительное сообщение",
                questions=[
                    "Вы уже успели перейти по ссылкам или ввести данные банковской карты / код из СМС?",
                    "Ожидали ли вы подобное сообщение или звонок?"
                ],
                quick_options=["Ничего не предпринимал", "Переходил по ссылке", "Ввёл данные карты", "Не ждал"]
            )

    async def generate_final_agent_plan(
        self,
        original_context: str,
        clarifications_dialog: list[dict],
        profile: str = "teen",
        image_bytes: Optional[bytes] = None,
        mime_type: str = "image/jpeg"
    ) -> FinalPlanResult:
        """
        Шаг 2 агентного цикла:
        Принимает профиль пользователя, исходное сообщение/скриншот и историю ответов на уточнения,
        и формирует окончательный персональный план спасения и защиты.
        """
        if not self.is_configured():
            return FinalPlanResult(
                is_scam=True,
                risk_level="Высокий (демо-режим)",
                scam_type="Не настроен GEMINI_API_KEY",
                summary="Требуется ключ Google Gemini API в .env для полноценного анализа.",
                user_status_evaluation="Внимание: не переводите средства и не сообщайте коды.",
                red_flags=["Отсутствует подключение к ИИ"],
                legal_warning=None,
                recommendations=["Не совершайте операций до подтверждения безопасности."]
            )

        try:
            dialog_str = "\n".join([
                f"- Вопрос бота: {qa.get('q', '')}\n  Ответ пользователя: {qa.get('a', '')}"
                for qa in clarifications_dialog
            ])

            prompt = (
                f"ИТОГОВЫЙ ЭТАП АГЕНТНОГО ЦИКЛА:\n"
                f"У тебя есть вся полнота информации: исходная угроза и конкретные ответы пользователя на твои уточняющие вопросы.\n\n"
                f"Исходное сообщение / ситуация:\n\"\"\"\n{original_context}\n\"\"\"\n\n"
                f"Ответы пользователя на уточнения:\n{dialog_str}\n\n"
                f"Сформируй исчерпывающий персональный план действий:\n"
                f"1. Оцени текущий статус пользователя (успел ли вовремя остановиться, либо данные уже утекли и нужна экстренная блокировка карт/счетов/сессий).\n"
                f"2. Дай пошаговые чёткие рекомендации, адаптированные под профиль пользователя '{profile}'."
            )

            contents = []
            if image_bytes:
                contents.append(types.Part.from_bytes(data=image_bytes, mime_type=mime_type))
            contents.append(prompt)

            response = self.client.models.generate_content(
                model=config.GEMINI_MODEL,
                contents=contents,
                config=types.GenerateContentConfig(
                    system_instruction=self._build_system_instruction(profile),
                    response_mime_type="application/json",
                    response_schema=FinalPlanResult,
                    temperature=0.2,
                )
            )
            return FinalPlanResult.model_validate_json(response.text)
        except Exception as e:
            logger.exception("Ошибка при вызове generate_final_agent_plan")
            return FinalPlanResult(
                is_scam=True,
                risk_level="Высокий",
                scam_type="Мошенническая схема",
                summary="На основе анализа ситуация несёт высокие риски потери средств или компрометации данных.",
                user_status_evaluation="Действуйте с максимальной осторожностью.",
                red_flags=["Признаки манипуляции и давления"],
                legal_warning=None,
                recommendations=[
                    "Немедленно прекратите общение с отправителем.",
                    "Если вводили данные карты — срочно заблокируйте её через официальное приложение банка.",
                    "Не переводите деньги ни под каким предлогом."
                ]
            )

    async def check_url(self, url: str, profile: str = "teen"):
        """Проверка ссылки на фишинг через link_checker и Gemini."""
        from link_checker import analyze_link
        return await analyze_link(
            url=url,
            ai_client=self.client if self.is_configured() else None,
            gemini_model=config.GEMINI_MODEL,
            profile=profile
        )

    def _build_system_instruction(self, profile: str = "teen") -> str:
        prof_text = PROFILE_INSTRUCTIONS.get(profile, PROFILE_INSTRUCTIONS["teen"])
        return f"{SYSTEM_INSTRUCTION}\n\n{prof_text}"

    async def analyze_text(self, text: str, profile: str = "teen") -> ScamAnalysisResult:
        if not self.is_configured():
            # Если ключ еще не указан, даем тестовый ответ с напоминанием
            return ScamAnalysisResult(
                is_scam=True,
                risk_level="Критический (демо-режим)",
                scam_type="Анализ недоступен (не настроен GEMINI_API_KEY)",
                summary="Бот работает в демонстрационном режиме, так как не указан GEMINI_API_KEY в .env.",
                red_flags=[
                    "В конфигурации отсутствует действующий ключ Google Gemini API",
                    "Для полноценного анализа добавьте GEMINI_API_KEY в файл .env"
                ],
                legal_warning="Помните: любые переводы неизвестным третьим лицам могут сделать вас соучастником преступления (дропперство).",
                recommendations=[
                    "Получите бесплатный API ключ на https://aistudio.google.com/",
                    "Укажите ключ в .env файле проекта и перезапустите бота"
                ]
            )

        try:
            # Запрос к Gemini с принудительной структурированной схемой Pydantic
            response = self.client.models.generate_content(
                model=config.GEMINI_MODEL,
                contents=f"Проанализируй следующее сообщение/ситуацию на признаки мошенничества, манипуляций или уголовных рисков (дропперство, финансирование нелегальной деятельности):\n\n\"\"\"\n{text}\n\"\"\"",
                config=types.GenerateContentConfig(
                    system_instruction=self._build_system_instruction(profile),
                    response_mime_type="application/json",
                    response_schema=ScamAnalysisResult,
                    temperature=0.2,
                )
            )

            # Парсим JSON-ответ в Pydantic модель
            result = ScamAnalysisResult.model_validate_json(response.text)
            return result
        except Exception as e:
            logger.exception("Ошибка при вызове Gemini API")
            # Запасной вариант при сбое сети или модели
            return ScamAnalysisResult(
                is_scam=True,
                risk_level="Высокий (ошибка обработки)",
                scam_type="Не удалось завершить автоматический анализ",
                summary=f"Произошла ошибка при анализе ИИ: {str(e)[:150]}",
                red_flags=["Не удалось связаться с сервером ИИ для проверки"],
                legal_warning=None,
                recommendations=["Не переводите деньги и не переходите по ссылкам до подтверждения безопасности."]
            )


    async def analyze_image(self, image_bytes: bytes, mime_type: str = "image/jpeg", user_comment: Optional[str] = None, profile: str = "teen") -> ScamAnalysisResult:
        if not self.is_configured():
            return ScamAnalysisResult(
                is_scam=True,
                risk_level="Критический (демо-режим)",
                scam_type="Анализ недоступен (не настроен GEMINI_API_KEY)",
                summary="Бот работает в демонстрационном режиме, так как не указан GEMINI_API_KEY в .env.",
                red_flags=["В конфигурации отсутствует действующий ключ Google Gemini API"],
                legal_warning=None,
                recommendations=["Получите бесплатный API ключ на https://aistudio.google.com/", "Укажите ключ в .env файле проекта и перезапустите бота"]
            )
        try:
            prompt = (
                "Проанализируй данный скриншот/изображение на признаки мошенничества, социальной инженерии, манипуляций, "
                "фишинга или уголовных рисков (дропперство, обналичивание, перевод по сторонним реквизитам за вознаграждение, "
                "покупка игровой валюты/криптовалюты, сомнительные ссылки, просьбы перевести деньги на 'безопасный счет'). "
                "Внимательно прочитай весь текст на изображении (OCR), проверь отправителей, суммы и реквизиты."
            )
            if user_comment and user_comment.strip():
                prompt += f"\n\nДополнительный комментарий пользователя к изображению:\n\"\"\"{user_comment.strip()}\"\"\""

            response = self.client.models.generate_content(
                model=config.GEMINI_MODEL,
                contents=[
                    types.Part.from_bytes(data=image_bytes, mime_type=mime_type),
                    prompt
                ],
                config=types.GenerateContentConfig(
                    system_instruction=self._build_system_instruction(profile),
                    response_mime_type="application/json",
                    response_schema=ScamAnalysisResult,
                    temperature=0.2,
                )
            )
            result = ScamAnalysisResult.model_validate_json(response.text)
            return result
        except Exception as e:
            logger.exception("Ошибка при вызове Gemini API (image)")
            return ScamAnalysisResult(
                is_scam=True,
                risk_level="Высокий (ошибка обработки)",
                scam_type="Не удалось завершить автоматический анализ",
                summary=f"Произошла ошибка при анализе ИИ: {str(e)[:150]}",
                red_flags=["Не удалось связаться с сервером ИИ для проверки"],
                legal_warning=None,
                recommendations=["Не переводите деньги и не переходите по ссылкам до подтверждения безопасности."]
            )

    async def analyze_voice(self, audio_bytes: bytes, mime_type: str = "audio/ogg", user_comment: Optional[str] = None, profile: str = "teen") -> ScamAnalysisResult:
        if not self.is_configured():
            return ScamAnalysisResult(
                is_scam=True,
                risk_level="Критический (демо-режим)",
                scam_type="Анализ недоступен (не настроен GEMINI_API_KEY)",
                summary="Бот работает в демонстрационном режиме, так как не указан GEMINI_API_KEY в .env.",
                red_flags=["В конфигурации отсутствует действующий ключ Google Gemini API"],
                legal_warning=None,
                recommendations=["Получите бесплатный API ключ на https://aistudio.google.com/", "Укажите ключ в .env файле проекта и перезапустите бота"]
            )
        try:
            prompt = (
                "Прослушай данную аудиозапись / голосовое сообщение.\n"
                "1. В поле 'transcription' обязательно сделай максимально точную текстовую расшифровку всего сказанного.\n"
                "2. Проанализируй сообщение на признаки мошенничества, социальной инженерии (давление, паника, спешка, "
                "легенды о 'звонке из службы безопасности банка/ФСБ/МВД/Следственного комитета', 'родственник попал в ДТП/беду', "
                "требования продиктовать SMS-код, код из push-уведомления, перевести деньги на 'безопасный счёт', "
                "предложения инвестиций, лёгкого заработка, дропперства или покупки крипты/игровой валюты).\n"
                "3. Вынеси вердикт в структурированном виде."
            )
            if user_comment and user_comment.strip():
                prompt += f"\n\nДополнительный комментарий пользователя к аудио:\n\"\"\"{user_comment.strip()}\"\"\""

            response = self.client.models.generate_content(
                model=config.GEMINI_MODEL,
                contents=[
                    types.Part.from_bytes(data=audio_bytes, mime_type=mime_type),
                    prompt
                ],
                config=types.GenerateContentConfig(
                    system_instruction=self._build_system_instruction(profile),
                    response_mime_type="application/json",
                    response_schema=ScamAnalysisResult,
                    temperature=0.2,
                )
            )
            result = ScamAnalysisResult.model_validate_json(response.text)
            return result
        except Exception as e:
            logger.exception("Ошибка при вызове Gemini API (voice)")
            return ScamAnalysisResult(
                is_scam=True,
                risk_level="Высокий (ошибка обработки)",
                scam_type="Не удалось завершить автоматический анализ голосового сообщения",
                summary=f"Произошла ошибка при анализе ИИ: {str(e)[:150]}",
                red_flags=["Не удалось обработать аудиодорожку через сервер ИИ"],
                legal_warning=None,
                recommendations=["Не выполняйте никаких инструкций из голосового сообщения до полной проверки собеседника."]
            )

    async def analyze_video(self, video_bytes: bytes, mime_type: str = "video/mp4", user_comment: Optional[str] = None, profile: str = "teen") -> ScamAnalysisResult:
        if not self.is_configured():
            return ScamAnalysisResult(
                is_scam=True,
                risk_level="Критический (демо-режим)",
                scam_type="Анализ недоступен (не настроен GEMINI_API_KEY)",
                summary="Бот работает в демонстрационном режиме, так как не указан GEMINI_API_KEY в .env.",
                red_flags=["В конфигурации отсутствует действующий ключ Google Gemini API"],
                legal_warning=None,
                recommendations=["Получите бесплатный API ключ на https://aistudio.google.com/", "Укажите ключ в .env файле проекта и перезапустите бота"]
            )
        try:
            prompt = (
                "Проанализируй данное видео (как видеоряд, так и аудиодорожку).\n"
                "1. Если в видео звучит речь, расшифруй её в поле 'transcription'.\n"
                "2. В поле 'visual_details' кратко опиши происходящее на экране (демонстрация графиков доходности, фальшивых приложений, балансов кошельков, документов, экран переписки, признаки дипфейка лица/голоса).\n"
                "3. Проанализируй материал на признаки мошенничества, финансовых пирамид, фейковых розыгрышей, вымогательства, сомнительных приложений или дропперства.\n"
                "4. Вынеси вердикт в структурированном виде."
            )
            if user_comment and user_comment.strip():
                prompt += f"\n\nДополнительный комментарий пользователя к видео:\n\"\"\"{user_comment.strip()}\"\"\""

            response = self.client.models.generate_content(
                model=config.GEMINI_MODEL,
                contents=[
                    types.Part.from_bytes(data=video_bytes, mime_type=mime_type),
                    prompt
                ],
                config=types.GenerateContentConfig(
                    system_instruction=self._build_system_instruction(profile),
                    response_mime_type="application/json",
                    response_schema=ScamAnalysisResult,
                    temperature=0.2,
                )
            )
            result = ScamAnalysisResult.model_validate_json(response.text)
            return result
        except Exception as e:
            logger.exception("Ошибка при вызове Gemini API (video)")
            return ScamAnalysisResult(
                is_scam=True,
                risk_level="Высокий (ошибка обработки)",
                scam_type="Не удалось завершить автоматический анализ видео",
                summary=f"Произошла ошибка при анализе ИИ: {str(e)[:150]}",
                red_flags=["Не удалось обработать видеофайл через сервер ИИ"],
                legal_warning=None,
                recommendations=["Не следуйте инструкциям из подозрительных видео и не устанавливайте сторонние файлы."]
            )

ai_service = AIService()
