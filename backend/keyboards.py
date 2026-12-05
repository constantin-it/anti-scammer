from typing import Optional
from aiogram.types import InlineKeyboardMarkup, InlineKeyboardButton, ReplyKeyboardMarkup, KeyboardButton

def get_main_keyboard() -> ReplyKeyboardMarkup:
    kb = [
        [
            KeyboardButton(text="🔍 Проверить текст / схему"),
            KeyboardButton(text="🔗 Проверить ссылку")
        ],
        [
            KeyboardButton(text="💡 Совет дня"),
            KeyboardButton(text="⚙️ Мой профиль")
        ],
        [
            KeyboardButton(text="🚨 Дропперство и переводы"),
            KeyboardButton(text="🎮 Схемы в играх (валюта/скины)")
        ],
        [
            KeyboardButton(text="🛡 Памятка безопасности")
        ]
    ]
    return ReplyKeyboardMarkup(keyboard=kb, resize_keyboard=True)

def get_cancel_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="❌ Отмена", callback_data="cancel_action")]
    ])

def get_onboarding_age_keyboard() -> InlineKeyboardMarkup:
    """Вопрос 1 онбординга: Возраст / возрастная группа"""
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="До 21 года (Подросток / Молодёжь)", callback_data="onb_age:teen")],
        [InlineKeyboardButton(text="22–54 года (Взрослый / Родитель)", callback_data="onb_age:adult")],
        [InlineKeyboardButton(text="55+ лет (Старшее поколение)", callback_data="onb_age:senior")]
    ])

def get_onboarding_target_keyboard() -> InlineKeyboardMarkup:
    """Вопрос 2 онбординга: Для кого проверяются сообщения"""
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="Для себя лично", callback_data="onb_target:self")],
        [InlineKeyboardButton(text="Для детей / подростков", callback_data="onb_target:kids")],
        [InlineKeyboardButton(text="Для пожилых родителей / бабушек и дедушек", callback_data="onb_target:seniors")]
    ])

def get_onboarding_channel_keyboard() -> InlineKeyboardMarkup:
    """Вопрос 3 онбординга: Где чаще всего приходят подозрительные сообщения"""
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="🎮 Игры, соцсети, Discord, Steam", callback_data="onb_channel:games")],
        [InlineKeyboardButton(text="📞 Звонки в мессенджерах, СМС от «банков»", callback_data="onb_channel:calls")],
        [InlineKeyboardButton(text="📦 Школа, секции, Госуслуги, маркетплейсы", callback_data="onb_channel:family")]
    ])

def get_profiles_keyboard(current_profile: str = "teen") -> InlineKeyboardMarkup:
    """Выбор и ручное переключение профиля через /profile"""
    icons = {
        "senior": "👵 Пожилой человек" + (" (активен ✅)" if current_profile == "senior" else ""),
        "teen": "⚡️ Подросток / Молодёжь" + (" (активен ✅)" if current_profile == "teen" else ""),
        "parent": "👨‍👩‍👧 Родитель" + (" (активен ✅)" if current_profile == "parent" else "")
    }
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text=icons["senior"], callback_data="set_profile:senior")],
        [InlineKeyboardButton(text=icons["teen"], callback_data="set_profile:teen")],
        [InlineKeyboardButton(text=icons["parent"], callback_data="set_profile:parent")],
        [InlineKeyboardButton(text="👥 Настроить супервизора (для пожилых)", callback_data="setup_supervisor")],
        [InlineKeyboardButton(text="🔄 Пройти онбординг заново", callback_data="restart_onboarding")]
    ])

def get_actions_keyboard(case_id: Optional[int] = None) -> InlineKeyboardMarkup:
    buttons = []
    if case_id is not None and case_id > 0:
        buttons.append([InlineKeyboardButton(text="🛡 Бот уберёг! Я не попался", callback_data=f"prevented:{case_id}")])
    buttons.append([InlineKeyboardButton(text="🔍 Проверить ещё сообщение / скриншот", callback_data="start_check")])
    buttons.append([InlineKeyboardButton(text="⚠️ Что делать, если уже перевёл?", callback_data="what_if_scammed")])
    return InlineKeyboardMarkup(inline_keyboard=buttons)

def get_clarification_quick_keyboard(options: list[str]) -> InlineKeyboardMarkup:
    """Генерирует инлайн-кнопки с быстрыми ответами на уточняющие вопросы агента."""
    kb = []
    # Размещаем по 2 кнопки в ряд
    row = []
    for i, opt in enumerate(options[:4]):
        row.append(InlineKeyboardButton(text=opt, callback_data=f"agent_ans:{i}"))
        if len(row) == 2:
            kb.append(row)
            row = []
    if row:
        kb.append(row)
    kb.append([InlineKeyboardButton(text="❌ Отменить проверку", callback_data="cancel_action")])
    return InlineKeyboardMarkup(inline_keyboard=kb)
