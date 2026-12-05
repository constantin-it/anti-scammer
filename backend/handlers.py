import html
from aiogram import Router, F
from aiogram.filters import CommandStart, Command
from aiogram.types import Message, CallbackQuery
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup

from ai_service import ai_service, ScamAnalysisResult, FinalPlanResult
from keyboards import (
    get_main_keyboard,
    get_cancel_keyboard,
    get_actions_keyboard,
    get_onboarding_age_keyboard,
    get_onboarding_target_keyboard,
    get_onboarding_channel_keyboard,
    get_profiles_keyboard,
    get_clarification_quick_keyboard
)
from tips import get_tip_of_the_day, get_random_tip
from database import (
    register_or_update_user,
    save_message,
    save_screenshot,
    save_media,
    record_scam_case,
    confirm_scam_prevented,
    get_scam_stats,
    get_user_profile,
    set_user_profile,
    complete_user_onboarding,
    set_user_supervisor
)

from link_checker import extract_urls, LinkAnalysisResult

router = Router()

class CheckState(StatesGroup):
    waiting_for_text = State()
    waiting_for_link = State()
    waiting_for_clarification = State()

def format_link_report(result: LinkAnalysisResult) -> str:
    risk_icons = {
        "Низкий": "🟢",
        "Безопасно": "🟢",
        "Средний": "🟡",
        "Подозрительно": "🟡",
        "Высокий": "🔴",
        "Критический": "⛔️"
    }
    icon = "⚠️"
    for k, v in risk_icons.items():
        if k.lower() in result.risk_level.lower():
            icon = v
            break

    factors_text = "\n".join([f"• {html.escape(f)}" for f in result.threat_factors])
    recs_text = "\n".join([f"👉 {html.escape(r)}" for r in result.recommendations])

    text = (
        f"<b>{icon} АНАЛИЗАТОР БЕЗОПАСНОСТИ ССЫЛОК</b>\n\n"
        f"🔗 <b>Проверяемый адрес:</b> <code>{html.escape(result.url)}</code>\n"
        f"🌐 <b>Домен:</b> <code>{html.escape(result.domain)}</code>\n"
        f"<b>Уровень риска:</b> <code>{html.escape(result.risk_level)}</code>\n"
    )

    if result.impersonated_brand:
        text += f"🎭 <b>Попытка маскировки под:</b> <i>{html.escape(result.impersonated_brand.upper())}</i>\n"

    if result.ip_address:
        text += f"🖥 <b>IP-сервера:</b> <code>{html.escape(result.ip_address)}</code>\n"

    text += f"\n<b>Вердикт:</b>\n{html.escape(result.verdict)}\n\n"

    if result.threat_factors:
        text += f"<b>🚩 Обнаруженные признаки фишинга:</b>\n{factors_text}\n\n"

    text += f"<b>🛡 Рекомендации:</b>\n{recs_text}"
    return text

def format_final_plan(result: FinalPlanResult) -> str:
    risk_icons = {
        "Низкий": "🟢",
        "Безопасно": "🟢",
        "Средний": "🟡",
        "Подозрительно": "🟡",
        "Высокий": "🔴",
        "Критический": "⛔️"
    }
    icon = "⚠️"
    for k, v in risk_icons.items():
        if k.lower() in result.risk_level.lower():
            icon = v
            break

    flags_text = "\n".join([f"• {html.escape(f)}" for f in result.red_flags])
    recs_text = "\n".join([f"👉 <b>{i+1}.</b> {html.escape(r)}" for i, r in enumerate(result.recommendations)])

    text = (
        f"<b>{icon} ИТОГОВАЯ ЭКСПЕРТИЗА БЕЗОПАСНОСТИ</b>\n\n"
        f"<b>Уровень опасности:</b> <code>{html.escape(result.risk_level)}</code>\n"
        f"<b>Схема:</b> <i>{html.escape(result.scam_type)}</i>\n\n"
        f"📌 <b>Оценка вашего положения:</b>\n{html.escape(result.user_status_evaluation)}\n\n"
        f"<b>Вердикт:</b>\n{html.escape(result.summary)}\n\n"
    )

    if result.red_flags:
        text += f"<b>🚩 Выявленные маркеры обмана:</b>\n{flags_text}\n\n"

    if result.legal_warning:
        text += (
            f"<b>⚖️ ЮРИДИЧЕСКАЯ И УГОЛОВНАЯ ОПАСНОСТЬ:</b>\n"
            f"⚠️ <i>{html.escape(result.legal_warning)}</i>\n\n"
        )

    text += f"<b>📋 ВАШ ПЕРСОНАЛЬНЫЙ ПЛАН ДЕЙСТВИЙ:</b>\n{recs_text}"
    return text

class OnboardingState(StatesGroup):
    waiting_for_age = State()
    waiting_for_target = State()
    waiting_for_channel = State()
    waiting_for_supervisor = State()

def format_report(result: ScamAnalysisResult) -> str:
    # Иконки для уровней риска
    risk_icons = {
        "Низкий": "🟢",
        "Безопасно": "🟢",
        "Средний": "🟡",
        "Подозрительно": "🟡",
        "Высокий": "🔴",
        "Критический": "⛔️"
    }
    
    icon = "⚠️"
    for k, v in risk_icons.items():
        if k.lower() in result.risk_level.lower():
            icon = v
            break

    flags_text = "\n".join([f"• {html.escape(f)}" for f in result.red_flags])
    recs_text = "\n".join([f"👉 {html.escape(r)}" for r in result.recommendations])

    text = (
        f"<b>{icon} ЭКСПЕРТИЗА БЕЗОПАСНОСТИ</b>\n\n"
        f"<b>Уровень опасности:</b> <code>{html.escape(result.risk_level)}</code>\n"
        f"<b>Тип схемы:</b> <i>{html.escape(result.scam_type)}</i>\n\n"
    )

    if result.transcription:
        text += f"🎙 <b>Расшифровка речи:</b>\n<i>«{html.escape(result.transcription)}»</i>\n\n"

    if result.visual_details:
        text += f"📹 <b>Визуальный анализ:</b>\n<i>{html.escape(result.visual_details)}</i>\n\n"

    text += f"<b>Резюме:</b>\n{html.escape(result.summary)}\n\n"

    if result.red_flags:
        text += f"<b>🚩 Тревожные признаки:</b>\n{flags_text}\n\n"

    if result.legal_warning:
        text += (
            f"<b>⚖️ ЮРИДИЧЕСКАЯ И УГОЛОВНАЯ ОПАСНОСТЬ:</b>\n"
            f"⚠️ <i>{html.escape(result.legal_warning)}</i>\n\n"
        )

    if result.recommendations:
        text += f"<b>🛡 Что делать:</b>\n{recs_text}"

    return text

PROFILE_NAMES = {
    "senior": "👵 Пожилой человек (простой язык, перестраховка, пошаговые шаги)",
    "teen": "⚡️ Подросток / Молодёжь (игры, скины, розыгрыши, дропперство, защита аккаунтов)",
    "parent": "👨‍👩‍👧 Родитель (семейная безопасность, школа, госуслуги, подсказки для детей)"
}

async def send_welcome_dashboard(message: Message, user_id: int, nick_display: str, visits_count: int, has_avatar: bool, is_new: bool = False):
    avatar_status = "🖼 Есть аватарка" if has_avatar else "👤 Без аватарки"
    greeting_header = (
        f"👋 Привет, <b>{nick_display}</b>!\n<i>Рад знакомству! (Профиль: {avatar_status})</i>\n\n"
        if is_new else
        f"🤝 <b>С возвращением, {nick_display}!</b>\n<i>Рады снова тебя видеть! (Визит №{visits_count} | {avatar_status})</i>\n\n"
    )

    stats = await get_scam_stats(user_id=user_id)
    total_exposed = stats.get("total_exposed", 0)
    total_rescued = stats.get("total_rescued", 0)
    user_exposed = stats.get("user_exposed", 0)

    prof_data = await get_user_profile(user_id)
    current_prof = prof_data.get("profile", "teen")
    supervisor_id = prof_data.get("supervisor_id")
    prof_title = PROFILE_NAMES.get(current_prof, "⚡️ Подросток / Молодёжь")

    stats_badge = (
        f"🛡 <b>Раскрыто мошенников и опасных схем:</b> <code>{total_exposed}</code>\n"
        f"🙌 <b>Помог людям не попасться на обман:</b> <code>{total_rescued}</code> раз(а)\n"
    )
    if user_exposed > 0:
        stats_badge += f"🎯 <i>Вам лично бот уже помог распознать {user_exposed} подозрительных ситуаций!</i>\n"

    daily_tip = get_tip_of_the_day()
    tip_block = (
        f"💡 <b>Совет дня: {html.escape(daily_tip['title'])}</b>\n"
        f"<i>{html.escape(daily_tip['text'])}</i>\n"
    )

    supervisor_info = f"\n👥 <i>Привязан супервизор: ID <code>{supervisor_id}</code> (опасные сообщения дублируются родственнику)</i>" if supervisor_id else ""

    welcome_text = (
        greeting_header +
        f"Я — <b>АнтиМошенник (AntiScammer)</b>, твой персональный AI-ассистент по цифровой безопасности.\n\n"
        f"👤 <b>Ваш активный профиль:</b> {prof_title}{supervisor_info}\n"
        f"<i>(Вы можете переключить профиль в любой момент командой /profile или кнопкой в меню)</i>\n\n"
        f"📊 <b>Наша статистика безопасности:</b>\n"
        f"{stats_badge}\n"
        f"{tip_block}\n"
        f"💡 <b>Что я умею анализировать:</b>\n"
        f"1. <b>Тексты и переписки</b> — выявление манипуляций, фишинга, угроз и шантажа.\n"
        f"2. <b>Ссылки и сайты</b> — проверка подозрительных URL на фишинг, поддельные домены и тайпсквоттинг.\n"
        f"3. <b>Скриншоты и изображения</b> — OCR-чтение диалогов, поддельных чеков, реквизитов и QR-кодов.\n"
        f"4. <b>Голосовые сообщения и аудио</b> — расшифровка речи и распознавание телефонного мошенничества, дипфейков и давления.\n"
        f"5. <b>Видео и кружочки</b> — анализ видеоряда и речи на признаки финансовых пирамид, фейковых розыгрышей и обмана.\n"
        f"6. <b>Защита от «дропперства»</b> — предупреждение об уголовной ответственности за переводы неизвестным лицам.\n\n"
        f"👇 <i>Отправь мне текст, ссылку, скриншот, голосовое сообщение или видео прямо сейчас!</i>"
    )
    await message.answer(welcome_text, reply_markup=get_main_keyboard(), parse_mode="HTML")
    await save_message(user_id=user_id, sender="bot", text=welcome_text)


@router.message(CommandStart())
async def cmd_start(message: Message, state: FSMContext):
    await state.clear()
    user = message.from_user

    has_avatar = False
    avatar_file_id = None
    try:
        user_photos = await message.bot.get_user_profile_photos(user_id=user.id, limit=1)
        if user_photos.total_count > 0 and user_photos.photos:
            has_avatar = True
            avatar_file_id = user_photos.photos[0][-1].file_id
    except Exception:
        pass

    is_new_user, visits_count, user_profile, onboarding_done = await register_or_update_user(
        user_id=user.id,
        username=user.username,
        first_name=user.first_name,
        last_name=user.last_name,
        has_avatar=has_avatar,
        avatar_file_id=avatar_file_id
    )

    nick_display = f"@{html.escape(user.username)}" if user.username else html.escape(user.first_name)

    # Если пользователь новый или ещё не завершил онбординг — запускаем интерактивный опрос
    if is_new_user or not onboarding_done:
        await state.set_state(OnboardingState.waiting_for_age)
        onb_text = (
            f"👋 <b>Добро пожаловать в AntiScammer AI, {nick_display}!</b>\n\n"
            f"Чтобы бот давал <b>максимально точные и полезные советы</b>, ответьте всего на 3 коротких вопроса.\n"
            f"Мы подберём для вас идеальный стиль анализа:\n\n"
            f"1️⃣ <b>Укажите вашу возрастную категорию:</b>"
        )
        await message.answer(onb_text, reply_markup=get_onboarding_age_keyboard(), parse_mode="HTML")
        await save_message(user_id=user.id, sender="bot", text=onb_text)
        return

    # Для вернувшихся пользователей с завершённым онбордингом — сразу дашборд
    await send_welcome_dashboard(
        message=message,
        user_id=user.id,
        nick_display=nick_display,
        visits_count=visits_count,
        has_avatar=has_avatar,
        is_new=False
    )


# ==========================================
# ХЭНДЛЕРЫ ОНБОРДИНГА И ПРОФИЛЕЙ
# ==========================================

@router.callback_query(F.data.startswith("onb_age:"))
async def onb_age_step(call: CallbackQuery, state: FSMContext):
    age_choice = call.data.split(":")[1]
    await state.update_data(age=age_choice)
    await state.set_state(OnboardingState.waiting_for_target)
    
    text = (
        "2️⃣ <b>Для кого вы чаще всего проверяете сообщения?</b>\n\n"
        "<i>Это поможет определить, с какими угрозами вы сталкиваетесь:</i>"
    )
    await call.message.edit_text(text, reply_markup=get_onboarding_target_keyboard(), parse_mode="HTML")
    await call.answer()


@router.callback_query(F.data.startswith("onb_target:"))
async def onb_target_step(call: CallbackQuery, state: FSMContext):
    target_choice = call.data.split(":")[1]
    await state.update_data(target=target_choice)
    await state.set_state(OnboardingState.waiting_for_channel)
    
    text = (
        "3️⃣ <b>Где чаще всего вы или ваши близкие получаете подозрительные сообщения?</b>"
    )
    await call.message.edit_text(text, reply_markup=get_onboarding_channel_keyboard(), parse_mode="HTML")
    await call.answer()


@router.callback_query(F.data.startswith("onb_channel:"))
async def onb_channel_step(call: CallbackQuery, state: FSMContext):
    channel_choice = call.data.split(":")[1]
    data = await state.get_data()
    age = data.get("age", "teen")
    target = data.get("target", "self")

    # Алгоритм подбора профиля
    if age == "senior" or target == "seniors":
        profile = "senior"
    elif age == "adult" or target == "kids" or channel_choice == "family":
        profile = "parent"
    else:
        profile = "teen"

    await complete_user_onboarding(user_id=call.from_user.id, profile=profile)
    await state.clear()

    profile_descs = {
        "senior": (
            "👵 <b>Ваш профиль: «Пожилой человек»</b>\n\n"
            "• <b>Стиль ответов:</b> Предельно простой и заботливый язык без сложных IT-терминов.\n"
            "• <b>Политика:</b> Низкий порог тревоги — перестраховка в любой подозрительной ситуации.\n"
            "• <b>Инструкции:</b> Чёткие пошаговые указания, что <b>категорически нельзя нажимать и делать</b>.\n"
            "• <b>Супервизор:</b> Доступна привязка доверенного родственника для дублирования тревог."
        ),
        "teen": (
            "⚡️ <b>Ваш профиль: «Подросток / Молодёжь»</b>\n\n"
            "• <b>Стиль ответов:</b> Современный динамичный язык без душных нотаций.\n"
            "• <b>Фокус:</b> Игровая валюта (Robux, Brawl, Steam), кража скинов и Telegram-аккаунтов.\n"
            "• <b>Безопасность:</b> Защита от дропперства и «лёгкого заработка» (ст. 159, 205.1 УК РФ)."
        ),
        "parent": (
            "👨‍👩‍👧 <b>Ваш профиль: «Родитель»</b>\n\n"
            "• <b>Стиль ответов:</b> Фокус на безопасности всей семьи и детей.\n"
            "• <b>Фокус:</b> Школьные чаты, кружки, фейковые сборы, пособия, Госуслуги.\n"
            "• <b>Подсказки:</b> Готовые советы, <i>как спокойно объяснить ребёнку или пожилому родителю</i>, почему это обман."
        )
    }

    result_text = (
        f"🎉 <b>Настройка завершена!</b>\n\n"
        f"{profile_descs.get(profile)}\n\n"
        f"<i>Вы можете в любой момент изменить профиль командой /profile или через меню.</i>"
    )
    await call.message.edit_text(result_text, parse_mode="HTML")
    await call.answer("Профиль успешно настроен!")

    # Отправляем главное меню и дашборд
    nick = f"@{call.from_user.username}" if call.from_user.username else call.from_user.first_name
    await send_welcome_dashboard(
        message=call.message,
        user_id=call.from_user.id,
        nick_display=nick,
        visits_count=1,
        has_avatar=False,
        is_new=True
    )


@router.message(Command("profile"))
@router.message(F.text == "⚙️ Мой профиль")
async def cmd_profile(message: Message):
    prof_data = await get_user_profile(message.from_user.id)
    current_prof = prof_data.get("profile", "teen")
    supervisor_id = prof_data.get("supervisor_id")
    prof_title = PROFILE_NAMES.get(current_prof, "⚡️ Подросток")

    sup_text = f"<code>{supervisor_id}</code>" if supervisor_id else "<i>не привязан</i>"

    text = (
        f"⚙️ <b>УПРАВЛЕНИЕ ПРОФИЛЕМ БЕЗОПАСНОСТИ</b>\n\n"
        f"Текущий профиль: <b>{prof_title}</b>\n"
        f"Доверенный супервизор: {sup_text}\n\n"
        f"Выберите профиль ниже, чтобы бот адаптировал язык, критерии опасности и рекомендации под вас или ваших близких:"
    )
    await message.answer(text, reply_markup=get_profiles_keyboard(current_prof), parse_mode="HTML")
    await save_message(user_id=message.from_user.id, sender="bot", text=text)


@router.callback_query(F.data.startswith("set_profile:"))
async def cb_set_profile(call: CallbackQuery):
    new_profile = call.data.split(":")[1]
    await set_user_profile(user_id=call.from_user.id, profile=new_profile)

    names = {
        "senior": "👵 Пожилой человек (простой язык, максимальная осторожность)",
        "teen": "⚡️ Подросток / Молодёжь (игры, скины, дропперство, Telegram)",
        "parent": "👨‍👩‍👧 Родитель (семейная безопасность, школа, подсказки детям)"
    }
    await call.answer(f"Профиль изменён на: {names.get(new_profile, new_profile)}")
    
    # Обновляем сообщение с клавиатурой
    await call.message.edit_reply_markup(reply_markup=get_profiles_keyboard(new_profile))
    confirm_text = f"✅ <b>Активный профиль переключён:</b>\n{names.get(new_profile)}\n\nТеперь все последующие анализы сообщений, скриншотов и звонков будут адаптированы под этот профиль!"
    await call.message.answer(confirm_text, parse_mode="HTML")
    await save_message(user_id=call.from_user.id, sender="bot", text=confirm_text)


@router.callback_query(F.data == "restart_onboarding")
async def cb_restart_onboarding(call: CallbackQuery, state: FSMContext):
    await state.set_state(OnboardingState.waiting_for_age)
    text = (
        "🔄 <b>Повторный онбординг</b>\n\n"
        "1️⃣ <b>Укажите вашу возрастную категорию:</b>"
    )
    await call.message.answer(text, reply_markup=get_onboarding_age_keyboard(), parse_mode="HTML")
    await call.answer()


@router.callback_query(F.data == "setup_supervisor")
async def cb_setup_supervisor(call: CallbackQuery, state: FSMContext):
    await state.set_state(OnboardingState.waiting_for_supervisor)
    text = (
        "👥 <b>Настройка доверенного родственника-супервизора</b>\n\n"
        "Если пожилому человеку или ребёнку поступит особо опасное сообщение или звонок, "
        "бот сможет отправить предупреждение доверенному контакту.\n\n"
        "👉 <b>Отправьте Telegram ID родственника</b> (числовой ID, например <code>1663339306</code>) "
        "или отправьте <code>0</code>, чтобы отключить супервизора.\n\n"
        "<i>(Свой ID родственник может узнать в любом сервисном боте, например @userinfobot)</i>"
    )
    await call.message.answer(text, reply_markup=get_cancel_keyboard(), parse_mode="HTML")
    await call.answer()


@router.message(OnboardingState.waiting_for_supervisor)
async def process_supervisor_id(message: Message, state: FSMContext):
    await state.clear()
    val = message.text.strip()
    if val == "0":
        await set_user_supervisor(user_id=message.from_user.id, supervisor_id=None)
        await message.answer("✅ Супервизор отключён.", reply_markup=get_main_keyboard())
        return

    if not val.isdigit():
        await message.answer("❌ Неверный формат ID. Отправьте только цифры (или 0 для отмены).", reply_markup=get_main_keyboard())
        return

    sup_id = int(val)
    await set_user_supervisor(user_id=message.from_user.id, supervisor_id=sup_id)
    text = f"✅ <b>Доверенный супервизор установлен!</b> (ID: <code>{sup_id}</code>)\nПри обнаружении критической опасности бот сможет продублировать тревогу родственнику."
    await message.answer(text, reply_markup=get_main_keyboard(), parse_mode="HTML")
    await save_message(user_id=message.from_user.id, sender="bot", text=text)


@router.message(F.text == "🔗 Проверить ссылку")
@router.message(Command("link"))
async def start_link_check(message: Message, state: FSMContext):
    await state.set_state(CheckState.waiting_for_link)
    text = (
        "🔗 <b>ПРОВЕРКА ССЫЛКИ НА ФИШИНГ</b>\n\n"
        "Отправьте подозрительную ссылку (например: <code>sber-pay-online.xyz</code>, <code>gosuslugi-bonus.ru</code>, <code>steam-community-trade.com</code>).\n\n"
        "🛡 <i>Агент проверит синтаксис, возраст зоны домена, тайпсквоттинг (маскировку под бренды) и вредоносность через Gemini.</i>"
    )
    await message.answer(text, reply_markup=get_cancel_keyboard(), parse_mode="HTML")
    await save_message(user_id=message.from_user.id, sender="bot", text=text)


@router.message(CheckState.waiting_for_link)
async def process_link_message(message: Message, state: FSMContext):
    await state.clear()
    urls = extract_urls(message.text)
    if not urls:
        raw_text = message.text.strip()
        if "." in raw_text and not " " in raw_text:
            urls = [raw_text]
        else:
            await message.answer("❌ В сообщении не найдена веб-ссылка. Пожалуйста, отправьте корректный адрес сайта.", reply_markup=get_main_keyboard())
            return

    target_url = urls[0]
    await message.bot.send_chat_action(chat_id=message.chat.id, action="typing")
    waiting_msg = await message.answer(f"🔍 <i>Сканирую ссылку <code>{html.escape(target_url)}</code> на фишинг и поддельные домены...</i>", parse_mode="HTML")

    try:
        prof_data = await get_user_profile(message.from_user.id)
        current_prof = prof_data.get("profile", "teen")
        supervisor_id = prof_data.get("supervisor_id")

        result = await ai_service.check_url(target_url, profile=current_prof)

        case_id = 0
        if result.is_phishing or any(lvl in result.risk_level.lower() for lvl in ["средний", "высокий", "критический"]):
            case_id = await record_scam_case(
                user_id=message.from_user.id,
                scam_type=f"Фишинг: {result.impersonated_brand or 'Поддельный сайт'}",
                risk_level=result.risk_level,
                summary=result.verdict,
                source="url"
            )
            if supervisor_id and any(lvl in result.risk_level.lower() for lvl in ["высокий", "критический"]):
                try:
                    sup_alert = (
                        f"🚨 <b>ВНИМАНИЕ СУПЕРВИЗОРУ! (Фишинговая ссылка)</b>\n\n"
                        f"Подопечный (ID: <code>{message.from_user.id}</code>) проверил опасную ссылку:\n"
                        f"🔗 <code>{html.escape(result.url)}</code>\n"
                        f"⚠️ <b>Риск:</b> <code>{html.escape(result.risk_level)}</code>\n"
                        f"📝 <b>Вердикт:</b> {html.escape(result.verdict)}\n\n"
                        f"<i>Убедитесь, что родственник не вводил данные карты или пароли!</i>"
                    )
                    await message.bot.send_message(chat_id=supervisor_id, text=sup_alert, parse_mode="HTML")
                except Exception as e:
                    logger.warning(f"Не удалось отправить уведомление супервизору: {e}")

        formatted_report = format_link_report(result)
        await waiting_msg.edit_text(
            formatted_report,
            reply_markup=get_actions_keyboard(case_id=case_id if case_id > 0 else None),
            parse_mode="HTML"
        )
        await save_message(user_id=message.from_user.id, sender="bot", text=formatted_report)
    except Exception as e:
        logger.exception("Ошибка проверки ссылки")
        err_text = f"❌ Не удалось завершить проверку ссылки: {html.escape(str(e))}"
        await waiting_msg.edit_text(err_text, reply_markup=get_main_keyboard(), parse_mode="HTML")
        await save_message(user_id=message.from_user.id, sender="bot", text=err_text)


@router.message(F.text == "🔍 Проверить текст / схему")
@router.message(Command("check"))
async def start_check_prompt(message: Message, state: FSMContext):
    await state.set_state(CheckState.waiting_for_text)
    prompt_text = (
        "📝 <b>Отправьте сообщение, скриншот, голосовое или видео:</b>\n\n"
        "<i>Например:\n"
        "— Голосовое сообщение от незнакомца или подозрительного абонента\n"
        "— Видеосообщение (кружочек) или запись экрана с предложением заработка\n"
        "— Скриншот диалога с подозрительным собеседником или чек перевода\n"
        "— Текст переписки от продавца игровой валюты\n"
        "— Просьбу перевести деньги по номеру телефона третьему лицу</i>"
    )
    await message.answer(prompt_text, reply_markup=get_cancel_keyboard(), parse_mode="HTML")
    await save_message(user_id=message.from_user.id, sender="bot", text=prompt_text)

@router.callback_query(F.data == "start_check")
async def cb_start_check(call: CallbackQuery, state: FSMContext):
    await state.set_state(CheckState.waiting_for_text)
    prompt_text = "📝 <b>Отправьте подозрительное сообщение или опишите ситуацию:</b>"
    await call.message.answer(prompt_text, reply_markup=get_cancel_keyboard(), parse_mode="HTML")
    await save_message(user_id=call.from_user.id, sender="bot", text=prompt_text)
    await call.answer()

@router.callback_query(F.data == "cancel_action")
async def cb_cancel(call: CallbackQuery, state: FSMContext):
    await state.clear()
    cancel_text = "❌ Действие отменено."
    await call.message.answer(cancel_text, reply_markup=get_main_keyboard())
    await save_message(user_id=call.from_user.id, sender="bot", text=cancel_text)
    await call.answer()

@router.message(F.text == "🚨 Дропперство и переводы")
async def info_droppers(message: Message):
    text = (
        "🚨 <b>ВНИМАНИЕ: ОПАСНОСТЬ ДРОППЕРСТВА И СТАТЕЙ УК РФ</b>\n\n"
        "Часто мошенники не используют свои карты, а просят вас перевести деньги «на карту человека/по номеру телефона».\n\n"
        "⚠️ <b>В чем реальная опасность:</b>\n"
        "1. <b>Финансирование экстремизма / терроризма:</b>\n"
        "Деньги от покупки игровой валюты или «выгодных обменов» направляются на счета запрещенных организаций. Вы можете оказаться фигурантом уголовного дела (вплоть до 15–20 лет лишения свободы).\n"
        "2. <b>Дропперство (отмывание денег):</b>\n"
        "Мошенники крадут деньги у пенсионеров и прогоняют через вас или просят вас принять/отправить платеж.\n\n"
        "🛑 <b>Золотое правило:</b>\n"
        "Никогда не покупайте ценности (аккаунты, валюту, скины) переводом по СБП/телефону частным неизвестным лицам в мессенджерах!"
    )
    await message.answer(text, reply_markup=get_actions_keyboard(), parse_mode="HTML")
    await save_message(user_id=message.from_user.id, sender="bot", text=text)

@router.message(F.text == "🎮 Схемы в играх (валюта/скины)")
async def info_games(message: Message):
    text = (
        "🎮 <b>СХЕМЫ С ИГРОВОЙ ВАЛЮТОЙ И СКИНАМИ</b>\n"
        "<i>(Robux, Brawl Stars, CS:GO, Telegram Stars, Steam)</i>\n\n"
        "📌 <b>Как работает схема:</b>\n"
        "1. В Telegram/Discord/VK предлагают купить донат или валюту в 2–3 раза дешевле официальной цены.\n"
        "2. «Продавец» просит перевести оплату по номеру телефона на российскую карту/кошелек якобы «поставщика» или «партнера».\n"
        "3. После перевода продавец либо удаляет переписку, либо говорит «платёж не дошёл, нужно повторить».\n"
        "4. Худший сценарий — карта получателя числится в базах МВД/Росфинмониторинга как дропперская или террористическая.\n\n"
        "✅ <b>Защита:</b>\n"
        "• Покупайте валюту только внутри официальных магазинов или проверенных площадок с холдом средств (гарантом).\n"
        "• Если предлагают перевести физлицу по номеру телефона — это 100% скам или криминал!"
    )
    await message.answer(text, reply_markup=get_actions_keyboard(), parse_mode="HTML")
    await save_message(user_id=message.from_user.id, sender="bot", text=text)

@router.message(F.text == "🛡 Памятка безопасности")
async def info_memo(message: Message):
    text = (
        "🛡 <b>ПАМЯТКА ЦИФРОВОЙ БЕЗОПАСНОСТИ</b>\n\n"
        "1. <b>Правило паузы:</b> Вас торопят? Сделайте паузу на 10 минут. Мошенники всегда играют на эмоциях и спешке.\n"
        "2. <b>Никаких SMS-кодов:</b> Коды подтверждения от банков и Госуслуг нельзя сообщать никому, даже «сотрудникам банка».\n"
        "3. <b>Проверка ссылок:</b> Внимательно смотрите на адрес сайта (например, <code>sber-bank.security.com</code> — это фейк, а не sberbank.ru).\n"
        "4. <b>Сомнительные переводы:</b> Не соглашайтесь «принять деньги на карту и перевести другу за вознаграждение».\n\n"
        "<i>Всегда проверяйте сомнительные предложения через нашего бота!</i>"
    )
    await message.answer(text, reply_markup=get_actions_keyboard(), parse_mode="HTML")
    await save_message(user_id=message.from_user.id, sender="bot", text=text)

@router.message(F.text == "💡 Совет дня")
@router.message(Command("tip"))
async def cmd_tip(message: Message):
    tip = get_random_tip()
    text = (
        f"💡 <b>Совет дня по безопасности: {html.escape(tip['title'])}</b>\n\n"
        f"{html.escape(tip['text'])}\n\n"
        f"<i>Помните: мошенники постоянно придумывают новые легенды. Будьте бдительны и проверяйте подозрительные сообщения в боте!</i>"
    )
    await message.answer(text, reply_markup=get_main_keyboard(), parse_mode="HTML")
    await save_message(user_id=message.from_user.id, sender="bot", text=text)

@router.callback_query(F.data == "what_if_scammed")
async def cb_what_if_scammed(call: CallbackQuery):
    text = (
        "🆘 <b>ЧТО ДЕЛАТЬ, ЕСЛИ ВЫ УЖЕ ПЕРЕВЕЛИ ДЕНЬГИ ИЛИ СООБЩИЛИ ДАННЫЕ:</b>\n\n"
        "1. <b>Срочно позвоните в банк</b> по номеру с обратной стороны карты:\n"
        "— Сообщите о мошеннической операции.\n"
        "— Заблокируйте скомпрометированную карту и доступ в онлайн-банк.\n"
        "2. <b>Зафиксируйте улики:</b>\n"
        "— Сделайте скриншоты переписки, профиля мошенника (с его ID/username), чека перевода.\n"
        "3. <b>Обратитесь в полицию:</b>\n"
        "— Напишите заявление в ближайшем отделении МВД или на официальном сайте мвд.рф.\n"
        "— Обязательно укажите реквизиты, куда ушли деньги (номер карты/телефона), чтобы вас не признали соучастником."
    )
    await call.message.answer(text, parse_mode="HTML")
    await save_message(user_id=call.from_user.id, sender="bot", text=text)
    await call.answer()


@router.message(F.photo | (F.document & F.document.mime_type.startswith("image/")))
async def process_user_photo(message: Message, state: FSMContext):
    await state.clear()
    await message.bot.send_chat_action(chat_id=message.chat.id, action="typing")
    waiting_msg = await message.answer("🤖 <i>Анализирую изображение через нейросеть Gemini... Пожалуйста, подождите несколько секунд.</i>", parse_mode="HTML")

    try:
        if message.photo:
            photo = message.photo[-1]
            file_id = photo.file_id
            mime_type = "image/jpeg"
        else:
            file_id = message.document.file_id
            mime_type = message.document.mime_type or "image/jpeg"

        file = await message.bot.get_file(file_id)
        if file.file_path and file.file_path.lower().endswith(".png"):
            mime_type = "image/png"
        elif file.file_path and file.file_path.lower().endswith(".webp"):
            mime_type = "image/webp"

        file_url = f"https://api.telegram.org/file/bot{message.bot.token}/{file.file_path}"
        await save_screenshot(user_id=message.from_user.id, file_id=file_id, url=file_url)

        # Скачиваем байты изображения
        buf = await message.bot.download(file)
        if hasattr(buf, "getvalue"):
            image_bytes = buf.getvalue()
        elif hasattr(buf, "read"):
            if hasattr(buf, "seek"):
                buf.seek(0)
            image_bytes = buf.read()
        else:
            image_bytes = buf

        prof_data = await get_user_profile(message.from_user.id)
        current_prof = prof_data.get("profile", "teen")

        # ШАГ 1 АГЕНТНОГО ЦИКЛА: Оценка необходимости уточнений
        context_str = f"Скриншот переписки/сообщения. Подпись пользователя: {message.caption or 'без подписи'}"
        decision = await ai_service.assess_clarification(
            input_text=context_str,
            profile=current_prof,
            image_bytes=image_bytes,
            mime_type=mime_type
        )

        if decision.needs_clarification and decision.questions:
            # Сохраняем состояние для многошагового диалога
            await state.set_state(CheckState.waiting_for_clarification)
            await state.update_data(
                source_type="image",
                original_text=context_str,
                file_id=file_id,
                mime_type=mime_type,
                preliminary_type=decision.preliminary_scam_type,
                questions=decision.questions,
                quick_options=decision.quick_options
            )

            q_text = "\n".join([f"• <b>{q}</b>" for q in decision.questions])
            agent_msg = (
                f"🧐 <b>Агент безопасности анализирует скриншот:</b>\n"
                f"Предварительный тип: <i>{html.escape(decision.preliminary_scam_type)}</i>\n\n"
                f"Чтобы составить <b>точный пошаговый план защиты</b>, ответьте на уточнение:\n\n"
                f"{q_text}\n\n"
                f"<i>Выберите кнопку ниже или напишите ответ текстом в чат:</i>"
            )
            await waiting_msg.edit_text(
                agent_msg,
                reply_markup=get_clarification_quick_keyboard(decision.quick_options),
                parse_mode="HTML"
            )
            await save_message(user_id=message.from_user.id, sender="bot", text=agent_msg)
            return

        # Если уточнения не требуются — сразу финальный план
        report = await ai_service.analyze_image(
            image_bytes=image_bytes,
            mime_type=mime_type,
            user_comment=message.caption,
            profile=current_prof
        )
        case_id = 0
        is_scam_or_risky = report.is_scam or any(lvl in report.risk_level.lower() for lvl in ["средний", "высокий", "критический"])
        if is_scam_or_risky:
            case_id = await record_scam_case(
                user_id=message.from_user.id,
                scam_type=report.scam_type,
                risk_level=report.risk_level,
                summary=report.summary,
                source="image"
            )

        formatted_text = format_report(report)
        await waiting_msg.edit_text(
            formatted_text,
            reply_markup=get_actions_keyboard(case_id=case_id if case_id > 0 else None),
            parse_mode="HTML"
        )
        await save_message(user_id=message.from_user.id, sender="bot", text=formatted_text)
    except Exception as e:
        logger.exception("Ошибка при обработке изображения")
        error_msg = f"❌ Не удалось завершить анализ: {html.escape(str(e))}\n\nПопробуйте ещё раз позже."
        await waiting_msg.edit_text(error_msg, reply_markup=get_main_keyboard(), parse_mode="HTML")
        await save_message(user_id=message.from_user.id, sender="bot", text=error_msg)


@router.message(F.voice | F.audio | (F.document & F.document.mime_type.startswith("audio/")))
async def process_user_voice(message: Message, state: FSMContext):
    await state.clear()
    await message.bot.send_chat_action(chat_id=message.chat.id, action="record_voice")
    waiting_msg = await message.answer(
        "🎙 <i>Слушаю, расшифровываю и анализирую аудиозапись через нейросеть Gemini... Пожалуйста, подождите.</i>",
        parse_mode="HTML"
    )

    try:
        if message.voice:
            file_id = message.voice.file_id
            mime_type = "audio/ogg"
            file_size = message.voice.file_size
        elif message.audio:
            file_id = message.audio.file_id
            mime_type = message.audio.mime_type or "audio/mpeg"
            file_size = message.audio.file_size
        else:
            file_id = message.document.file_id
            mime_type = message.document.mime_type or "audio/ogg"
            file_size = message.document.file_size

        if file_size and file_size > 20 * 1024 * 1024:
            await waiting_msg.edit_text(
                "⚠️ <b>Аудиофайл слишком большой (более 20 МБ).</b>\nПожалуйста, отправьте более короткий фрагмент записи.",
                reply_markup=get_main_keyboard(),
                parse_mode="HTML"
            )
            return

        file = await message.bot.get_file(file_id)
        file_url = f"https://api.telegram.org/file/bot{message.bot.token}/{file.file_path}"
        await save_media(user_id=message.from_user.id, file_id=file_id, media_type="voice", url=file_url)

        buf = await message.bot.download(file)
        if hasattr(buf, "getvalue"):
            audio_bytes = buf.getvalue()
        elif hasattr(buf, "read"):
            if hasattr(buf, "seek"):
                buf.seek(0)
            audio_bytes = buf.read()
        else:
            audio_bytes = buf

        prof_data = await get_user_profile(message.from_user.id)
        current_prof = prof_data.get("profile", "teen")
        supervisor_id = prof_data.get("supervisor_id")

        report = await ai_service.analyze_voice(
            audio_bytes=audio_bytes,
            mime_type=mime_type,
            user_comment=message.caption,
            profile=current_prof
        )
        case_id = 0
        is_scam_or_risky = report.is_scam or any(lvl in report.risk_level.lower() for lvl in ["средний", "высокий", "критический"])
        if is_scam_or_risky:
            case_id = await record_scam_case(
                user_id=message.from_user.id,
                scam_type=report.scam_type,
                risk_level=report.risk_level,
                summary=report.summary,
                source="voice"
            )
            if supervisor_id and any(lvl in report.risk_level.lower() for lvl in ["высокий", "критический"]):
                try:
                    sup_alert = (
                        f"🚨 <b>ВНИМАНИЕ СУПЕРВИЗОРУ!</b>\n\n"
                        f"Ваш подопечный (ID: <code>{message.from_user.id}</code>) только что проверил подозрительное голосовое сообщение!\n\n"
                        f"⚠️ <b>Уровень опасности:</b> <code>{html.escape(report.risk_level)}</code>\n"
                        f"📌 <b>Тип:</b> {html.escape(report.scam_type)}\n"
                        f"🎙 <b>Расшифровка:</b> <i>«{html.escape(report.transcription or '')}»</i>\n"
                        f"📝 <b>Вердикт ИИ:</b> {html.escape(report.summary)}\n\n"
                        f"<i>Рекомендуем связаться с родственником!</i>"
                    )
                    await message.bot.send_message(chat_id=supervisor_id, text=sup_alert, parse_mode="HTML")
                except Exception as e:
                    logger.warning(f"Не удалось отправить уведомление супервизору: {e}")

        formatted_text = format_report(report)
        await waiting_msg.edit_text(
            formatted_text,
            reply_markup=get_actions_keyboard(case_id=case_id if case_id > 0 else None),
            parse_mode="HTML"
        )
        await save_message(user_id=message.from_user.id, sender="bot", text=formatted_text)
    except Exception as e:
        logger.exception("Ошибка при обработке аудио/голосового сообщения")
        error_msg = f"❌ Не удалось завершить анализ голосового сообщения: {html.escape(str(e))}\n\nПопробуйте ещё раз позже."
        await waiting_msg.edit_text(error_msg, reply_markup=get_main_keyboard(), parse_mode="HTML")
        await save_message(user_id=message.from_user.id, sender="bot", text=error_msg)


@router.message(F.video | F.video_note | (F.document & F.document.mime_type.startswith("video/")))
async def process_user_video(message: Message, state: FSMContext):
    await state.clear()
    await message.bot.send_chat_action(chat_id=message.chat.id, action="upload_video")
    waiting_msg = await message.answer(
        "📹 <i>Анализирую видеоряд и аудиодорожку через нейросеть Gemini... Это может занять несколько секунд.</i>",
        parse_mode="HTML"
    )

    try:
        if message.video:
            file_id = message.video.file_id
            mime_type = message.video.mime_type or "video/mp4"
            file_size = message.video.file_size
        elif message.video_note:
            file_id = message.video_note.file_id
            mime_type = "video/mp4"
            file_size = message.video_note.file_size
        else:
            file_id = message.document.file_id
            mime_type = message.document.mime_type or "video/mp4"
            file_size = message.document.file_size

        if file_size and file_size > 20 * 1024 * 1024:
            await waiting_msg.edit_text(
                "⚠️ <b>Видео слишком большое (более 20 МБ).</b>\nПожалуйста, отправьте более короткий фрагмент видео.",
                reply_markup=get_main_keyboard(),
                parse_mode="HTML"
            )
            return

        file = await message.bot.get_file(file_id)
        file_url = f"https://api.telegram.org/file/bot{message.bot.token}/{file.file_path}"
        await save_media(user_id=message.from_user.id, file_id=file_id, media_type="video", url=file_url)

        buf = await message.bot.download(file)
        if hasattr(buf, "getvalue"):
            video_bytes = buf.getvalue()
        elif hasattr(buf, "read"):
            if hasattr(buf, "seek"):
                buf.seek(0)
            video_bytes = buf.read()
        else:
            video_bytes = buf

        prof_data = await get_user_profile(message.from_user.id)
        current_prof = prof_data.get("profile", "teen")
        supervisor_id = prof_data.get("supervisor_id")

        report = await ai_service.analyze_video(
            video_bytes=video_bytes,
            mime_type=mime_type,
            user_comment=message.caption,
            profile=current_prof
        )
        case_id = 0
        is_scam_or_risky = report.is_scam or any(lvl in report.risk_level.lower() for lvl in ["средний", "высокий", "критический"])
        if is_scam_or_risky:
            case_id = await record_scam_case(
                user_id=message.from_user.id,
                scam_type=report.scam_type,
                risk_level=report.risk_level,
                summary=report.summary,
                source="video"
            )
            if supervisor_id and any(lvl in report.risk_level.lower() for lvl in ["высокий", "критический"]):
                try:
                    sup_alert = (
                        f"🚨 <b>ВНИМАНИЕ СУПЕРВИЗОРУ!</b>\n\n"
                        f"Ваш подопечный (ID: <code>{message.from_user.id}</code>) проверил опасное видео!\n\n"
                        f"⚠️ <b>Уровень опасности:</b> <code>{html.escape(report.risk_level)}</code>\n"
                        f"📌 <b>Тип:</b> {html.escape(report.scam_type)}\n"
                        f"📝 <b>Вердикт ИИ:</b> {html.escape(report.summary)}\n\n"
                        f"<i>Рекомендуем связаться с родственником!</i>"
                    )
                    await message.bot.send_message(chat_id=supervisor_id, text=sup_alert, parse_mode="HTML")
                except Exception as e:
                    logger.warning(f"Не удалось отправить уведомление супервизору: {e}")

        formatted_text = format_report(report)
        await waiting_msg.edit_text(
            formatted_text,
            reply_markup=get_actions_keyboard(case_id=case_id if case_id > 0 else None),
            parse_mode="HTML"
        )
        await save_message(user_id=message.from_user.id, sender="bot", text=formatted_text)
    except Exception as e:
        logger.exception("Ошибка при обработке видео")
        error_msg = f"❌ Не удалось завершить анализ видео: {html.escape(str(e))}\n\nПопробуйте ещё раз позже."
        await waiting_msg.edit_text(error_msg, reply_markup=get_main_keyboard(), parse_mode="HTML")
        await save_message(user_id=message.from_user.id, sender="bot", text=error_msg)


@router.message(CheckState.waiting_for_text)
@router.message(F.text)
async def process_user_text(message: Message, state: FSMContext):
    # Если мы уже ждём ответ на уточнение от агента — перенаправляем в агентный обработчик
    current_state = await state.get_state()
    if current_state == CheckState.waiting_for_clarification.state:
        await process_agent_clarification_answer(message, state)
        return

    await state.clear()
    await message.bot.send_chat_action(chat_id=message.chat.id, action="typing")
    waiting_msg = await message.answer("🤖 <i>Агент безопасности оценивает ситуацию... Пожалуйста, подождите.</i>", parse_mode="HTML")
    
    try:
        prof_data = await get_user_profile(message.from_user.id)
        current_prof = prof_data.get("profile", "teen")

        # Если сообщение представляет собой отдельную ссылку или содержит ссылки — проверяем ссылки
        found_urls = extract_urls(message.text)
        is_pure_url = bool(found_urls) and (len(message.text.strip().split()) <= 2 or message.text.strip().startswith("http") or message.text.strip().startswith("www."))
        if is_pure_url and found_urls:
            target_url = found_urls[0]
            link_result = await ai_service.check_url(target_url, profile=current_prof)
            case_id = 0
            if link_result.is_phishing or any(lvl in link_result.risk_level.lower() for lvl in ["средний", "высокий", "критический"]):
                case_id = await record_scam_case(
                    user_id=message.from_user.id,
                    scam_type=f"Фишинг: {link_result.impersonated_brand or 'Поддельный сайт'}",
                    risk_level=link_result.risk_level,
                    summary=link_result.verdict,
                    source="url"
                )
                if supervisor_id and any(lvl in link_result.risk_level.lower() for lvl in ["высокий", "критический"]):
                    try:
                        sup_alert = (
                            f"🚨 <b>ВНИМАНИЕ СУПЕРВИЗОРУ! (Фишинговая ссылка)</b>\n\n"
                            f"Подопечный (ID: <code>{message.from_user.id}</code>) проверил опасную ссылку:\n"
                            f"🔗 <code>{html.escape(link_result.url)}</code>\n"
                            f"⚠️ <b>Риск:</b> <code>{html.escape(link_result.risk_level)}</code>\n"
                            f"📝 <b>Вердикт:</b> {html.escape(link_result.verdict)}\n\n"
                            f"<i>Убедитесь, что родственник не вводил данные карты или пароли!</i>"
                        )
                        await message.bot.send_message(chat_id=supervisor_id, text=sup_alert, parse_mode="HTML")
                    except Exception as e:
                        logger.warning(f"Не удалось отправить уведомление супервизору: {e}")

            formatted_report = format_link_report(link_result)
            await waiting_msg.edit_text(
                formatted_report,
                reply_markup=get_actions_keyboard(case_id=case_id if case_id > 0 else None),
                parse_mode="HTML"
            )
            await save_message(user_id=message.from_user.id, sender="bot", text=formatted_report)
            return

        # ШАГ 1 АГЕНТНОГО ЦИКЛА: Оценка необходимости уточняющих вопросов
        decision = await ai_service.assess_clarification(input_text=message.text, profile=current_prof)

        if decision.needs_clarification and decision.questions:
            await state.set_state(CheckState.waiting_for_clarification)
            await state.update_data(
                source_type="text",
                original_text=message.text,
                preliminary_type=decision.preliminary_scam_type,
                questions=decision.questions,
                quick_options=decision.quick_options
            )

            q_text = "\n".join([f"• <b>{q}</b>" for q in decision.questions])
            agent_msg = (
                f"🧐 <b>Агент безопасности анализирует ситуацию:</b>\n"
                f"Предварительный тип: <i>{html.escape(decision.preliminary_scam_type)}</i>\n\n"
                f"Чтобы составить <b>точный пошаговый план защиты</b>, ответьте на уточнение:\n\n"
                f"{q_text}\n\n"
                f"<i>Нажмите кнопку ниже или напишите ответ текстом в чат:</i>"
            )
            await waiting_msg.edit_text(
                agent_msg,
                reply_markup=get_clarification_quick_keyboard(decision.quick_options),
                parse_mode="HTML"
            )
            await save_message(user_id=message.from_user.id, sender="bot", text=agent_msg)
            return

        # Если уточнения не требуются — сразу финальный вердикт
        report = await ai_service.analyze_text(message.text, profile=current_prof)
        case_id = 0
        is_scam_or_risky = report.is_scam or any(lvl in report.risk_level.lower() for lvl in ["средний", "высокий", "критический"])
        if is_scam_or_risky:
            case_id = await record_scam_case(
                user_id=message.from_user.id,
                scam_type=report.scam_type,
                risk_level=report.risk_level,
                summary=report.summary,
                source="text"
            )

        formatted_text = format_report(report)
        await waiting_msg.edit_text(
            formatted_text,
            reply_markup=get_actions_keyboard(case_id=case_id if case_id > 0 else None),
            parse_mode="HTML"
        )
        await save_message(user_id=message.from_user.id, sender="bot", text=formatted_text)
    except Exception as e:
        error_msg = f"❌ Не удалось завершить анализ: {html.escape(str(e))}\n\nПопробуйте ещё раз позже."
        await waiting_msg.edit_text(
            error_msg,
            reply_markup=get_main_keyboard(),
            parse_mode="HTML"
        )
        await save_message(user_id=message.from_user.id, sender="bot", text=error_msg)


# ==========================================
# ШАГ 2 АГЕНТНОГО ЦИКЛА: Обработка ответов на уточнения
# ==========================================

@router.callback_query(F.data.startswith("agent_ans:"))
async def cb_agent_quick_answer(call: CallbackQuery, state: FSMContext):
    idx_str = call.data.split(":")[1]
    data = await state.get_data()
    quick_options = data.get("quick_options", [])
    
    idx = int(idx_str) if idx_str.isdigit() else 0
    chosen_answer = quick_options[idx] if idx < len(quick_options) else "Выбрано действие"

    await call.message.edit_reply_markup(reply_markup=None)
    await execute_agent_final_step(
        user_id=call.from_user.id,
        user_answer=chosen_answer,
        state=state,
        target_message=call.message
    )
    await call.answer()


@router.message(CheckState.waiting_for_clarification)
async def process_agent_clarification_answer(message: Message, state: FSMContext):
    user_answer = message.text.strip()
    await execute_agent_final_step(
        user_id=message.from_user.id,
        user_answer=user_answer,
        state=state,
        target_message=message
    )


async def execute_agent_final_step(user_id: int, user_answer: str, state: FSMContext, target_message: Message):
    data = await state.get_data()
    await state.clear()

    source_type = data.get("source_type", "text")
    original_text = data.get("original_text", "")
    questions = data.get("questions", ["Уточняющий вопрос"])
    file_id = data.get("file_id")
    mime_type = data.get("mime_type", "image/jpeg")

    prof_data = await get_user_profile(user_id)
    current_prof = prof_data.get("profile", "teen")
    supervisor_id = prof_data.get("supervisor_id")

    await target_message.bot.send_chat_action(chat_id=target_message.chat.id, action="typing")
    waiting_msg = await target_message.answer(
        "🧠 <i>Агент кибербезопасности сопоставляет исходные данные с вашими ответами и формирует финальный план защиты...</i>",
        parse_mode="HTML"
    )

    try:
        image_bytes = None
        if file_id and source_type == "image":
            file = await target_message.bot.get_file(file_id)
            buf = await target_message.bot.download(file)
            image_bytes = buf.getvalue() if hasattr(buf, "getvalue") else (buf.read() if hasattr(buf, "read") else buf)

        clarifications = [
            {"q": "; ".join(questions), "a": user_answer}
        ]

        # Вызов финального агентного синтеза плана
        final_plan = await ai_service.generate_final_agent_plan(
            original_context=original_text,
            clarifications_dialog=clarifications,
            profile=current_prof,
            image_bytes=image_bytes,
            mime_type=mime_type
        )

        case_id = 0
        is_scam = final_plan.is_scam or any(lvl in final_plan.risk_level.lower() for lvl in ["средний", "высокий", "критический"])
        if is_scam:
            case_id = await record_scam_case(
                user_id=user_id,
                scam_type=final_plan.scam_type,
                risk_level=final_plan.risk_level,
                summary=final_plan.summary,
                source=f"{source_type}+agent"
            )
            # Дублирование супервизору
            if supervisor_id and any(lvl in final_plan.risk_level.lower() for lvl in ["высокий", "критический"]):
                try:
                    sup_alert = (
                        f"🚨 <b>ВНИМАНИЕ СУПЕРВИЗОРУ! (Агентный аудит)</b>\n\n"
                        f"Ваш подопечный (ID: <code>{user_id}</code>) прошёл проверку инцидента безопасности!\n\n"
                        f"⚠️ <b>Опасность:</b> <code>{html.escape(final_plan.risk_level)}</code>\n"
                        f"📌 <b>Схема:</b> {html.escape(final_plan.scam_type)}\n"
                        f"📝 <b>Статус пользователя:</b> {html.escape(final_plan.user_status_evaluation)}\n"
                        f"👉 <b>Вердикт:</b> {html.escape(final_plan.summary)}\n\n"
                        f"<i>Рекомендуем связаться с родственником для контроля ситуации.</i>"
                    )
                    await target_message.bot.send_message(chat_id=supervisor_id, text=sup_alert, parse_mode="HTML")
                except Exception as e:
                    logger.warning(f"Не удалось отправить уведомление супервизору: {e}")

        formatted_plan = format_final_plan(final_plan)
        await waiting_msg.edit_text(
            formatted_plan,
            reply_markup=get_actions_keyboard(case_id=case_id if case_id > 0 else None),
            parse_mode="HTML"
        )
        await save_message(user_id=user_id, sender="bot", text=formatted_plan)

    except Exception as e:
        logger.exception("Ошибка при формировании финального агентного плана")
        err_text = f"❌ Не удалось сформировать персональный план: {html.escape(str(e))}\n\nПопробуйте ещё раз позже."
        await waiting_msg.edit_text(err_text, reply_markup=get_main_keyboard(), parse_mode="HTML")
        await save_message(user_id=user_id, sender="bot", text=err_text)


@router.callback_query(F.data.startswith("prevented:"))
async def cb_prevented(call: CallbackQuery):
    case_id_str = call.data.split(":", 1)[1]
    case_id = int(case_id_str) if case_id_str.isdigit() else 0
    await confirm_scam_prevented(case_id=case_id, user_id=call.from_user.id)

    stats = await get_scam_stats()
    text = (
        "🎉 <b>Отличная работа! Вы спасли свои деньги и безопасность!</b>\n\n"
        "Главное оружие против мошенников — бдительность и пауза перед переводом.\n\n"
        f"📊 Всего бот помог раскрыть уже <b>{stats['total_exposed']}</b> опасных схем и уберёг людей от потери средств.\n\n"
        "<i>Расскажите о боте друзьям и близким, чтобы они тоже не попались в мошенническую ловушку!</i> 🛡"
    )
    await call.answer("🛡 Рады, что уберегли вас от мошенников! Статистика обновлена.", show_alert=True)
    await call.message.answer(text, reply_markup=get_main_keyboard(), parse_mode="HTML")
    await save_message(user_id=call.from_user.id, sender="bot", text=text)


@router.message(Command("admin"))
async def cmd_admin(message: Message):
    # Проверка прав администратора
    is_admin = (config.ADMIN_ID and message.from_user.id == config.ADMIN_ID) or config.ADMIN_ID == 0
    if not is_admin:
        await message.answer("⛔️ <b>Доступ ограничен.</b> Эта команда доступна только администратору бота.")
        return

    from database import get_admin_dashboard_stats, get_top_active_users
    stats = await get_admin_dashboard_stats()
    top_users = await get_top_active_users(limit=5)

    top_text = "\n".join([
        f"• <b>{html.escape(u['first_name'] or 'User')}</b> (@{html.escape(u['username'] or '—')} | <code>{u['user_id']}</code>): {u['messages_count']} сообщ."
        for u in top_users
    ])

    admin_msg = (
        f"👑 <b>ПАНЕЛЬ АДМИНИСТРАТОРА ANTISCAMMER</b>\n\n"
        f"📊 <b>Общая статистика:</b>\n"
        f"👥 Всего пользователей: <b>{stats['total_users']}</b>\n"
        f"💬 Всего сообщений: <b>{stats['total_messages']}</b>\n"
        f"🚨 Раскрыто мошенников: <b>{stats['total_scams']}</b>\n"
        f"🙌 Людей спасено: <b>{stats['total_rescued']}</b>\n"
        f"📁 Медиафайлов: <b>{stats['total_media']}</b>\n\n"
        f"🏆 <b>Топ активных пользователей:</b>\n{top_text}\n\n"
        f"🌐 <b>Веб-интерфейс базы данных (просмотр сообщений):</b>\n"
        f"👉 <a href=\"http://localhost:{config.WEB_PORT}\">http://localhost:{config.WEB_PORT}</a>\n\n"
        f"<i>В веб-интерфейсе вы можете нажать на любого пользователя, читать полные диалоги в реальном времени, экспортировать историю переписки и просматривать журнал мошенников.</i>"
    )
    await message.answer(admin_msg, parse_mode="HTML", disable_web_page_preview=True)

