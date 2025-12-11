import requests
import logging
import json
from telegram import Update, ReplyKeyboardMarkup, KeyboardButton
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters
from keys import API_TOKEN, NIST_API_KEY
from datetime import datetime, timedelta

# Настройка логов
logging.basicConfig(
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    level=logging.INFO
)
# Файл для хранения пользователей
USERS_FILE = "users.json"
# Загрузка данных о пользователях
def load_users():
    try:
        with open(USERS_FILE, 'r', encoding='utf-8') as file:
            return json.load(file)
    except FileNotFoundError:
        return {"users": {}}
    except Exception as error:
        print(f"Ошибка загрузки: {error}")
        return {"users": {}}

# Сохранение данных о пользователях
def save_users(data):
    try:
        with open(USERS_FILE, 'w', encoding='utf-8') as file:
            json.dump(data, file, indent=2, ensure_ascii=False)
        return True
    except Exception as error:
        print(f"Ошибка сохранения: {error}")
        return False

# Получение уязвимостей из NIST
def get_vulnerabilities_from_nist():
    try:
        today = datetime.now()
        week_ago = today - timedelta(days=7)
        
        start_date_str = week_ago.strftime("%Y-%m-%dT%H:%M:%S.000")
        end_date_str = today.strftime("%Y-%m-%dT%H:%M:%S.000")
        
        api_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        request_params = {
            'pubStartDate': start_date_str,
            'pubEndDate': end_date_str,
            'resultsPerPage': 10,
            'startIndex': 0
        }
        request_headers = {'apiKey': NIST_API_KEY}
        
        api_response = requests.get(api_url, params=request_params, headers=request_headers, timeout=30)
        
        if api_response.status_code == 200:
            response_data = api_response.json()
            vulnerabilities_list = response_data.get('vulnerabilities', [])
            total_count = response_data.get('totalResults', 0)
            
            if vulnerabilities_list and total_count > 0:
                result_text = "🔴 УЯЗВИМОСТИ ЗА ПОСЛЕДНЮЮ НЕДЕЛЮ:\n\n"
                
                for index, vulnerability in enumerate(vulnerabilities_list[:5]):
                    cve_info = vulnerability.get('cve', {})
                    cve_id = cve_info.get('id', 'CVE-XXXX-XXXXX')
                    
                    description_list = cve_info.get('descriptions', [])
                    vulnerability_description = "Описание недоступно"
                    
                    for desc in description_list:
                        if desc.get('lang') == 'en':
                            vulnerability_description = desc.get('value', 'Описание недоступно')
                            break
                    
                    metrics_data = cve_info.get('metrics', {})
                    cvss_score_value = "N/A"
                    severity_level = "⚪"
                    cvss_version_info = ""
                    
                    if 'cvssMetricV31' in metrics_data:
                        cvss_info = metrics_data['cvssMetricV31'][0]
                        cvss_score_value = cvss_info['cvssData']['baseScore']
                        cvss_version_info = "v3.1"
                    elif 'cvssMetricV30' in metrics_data:
                        cvss_info = metrics_data['cvssMetricV30'][0]
                        cvss_score_value = cvss_info['cvssData']['baseScore']
                        cvss_version_info = "v3.0"
                    elif 'cvssMetricV2' in metrics_data:
                        cvss_info = metrics_data['cvssMetricV2'][0]
                        cvss_score_value = cvss_info['cvssData']['baseScore']
                        cvss_version_info = "v2.0"
                    
                    if cvss_score_value != "N/A":
                        score_number = float(cvss_score_value)
                        if score_number >= 9.0:
                            severity_level = "🔴 КРИТИЧЕСКАЯ"
                        elif score_number >= 7.0:
                            severity_level = "🟠 ВЫСОКАЯ" 
                        elif score_number >= 4.0:
                            severity_level = "🟡 СРЕДНЯЯ"
                        else:
                            severity_level = "🟢 НИЗКАЯ"
                    
                    vulnerability_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                    
                    result_text += f"{index+1}. {severity_level} - {cvss_score_value}/10 ({cvss_version_info})\n"
                    result_text += f"   🔗 <a href='{vulnerability_url}'>{cve_id}</a>\n"
                    result_text += f"   📝 {vulnerability_description}\n\n"
                
                result_text += f"📊 Всего уязвимостей за неделю: {total_count}\n"
                result_text += "🕒 Данные обновлены: " + datetime.now().strftime("%d.%m.%Y %H:%M")
                return result_text
            else:
                return "✅ За последнюю неделю не найдено новых уязвимостей в базе NIST."
        else:
            return "❌ Не удалось получить данные от NIST API. Попробуйте позже."
            
    except requests.exceptions.Timeout:
        return "⏰ Таймаут при запросе данных. Попробуйте позже."
        
    except requests.exceptions.ConnectionError:
        return "🔌 Ошибка подключения к серверу NIST. Проверьте интернет-соединение."
        
    except Exception as error:
        return f"⚠️ Произошла ошибка при получении данных: {str(error)[:100]}..."

# Команда /start
async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.message.from_user
    user_name = user.first_name
    
    users_data = load_users()
    user_id = str(user.id)
    
    user_info = {
        "id": user_id,
        "username": user.username,
        "first_name": user.first_name,
        "last_name": user.last_name,
        "first_seen": datetime.now().isoformat(),
        "last_activity": datetime.now().isoformat()
    }
    
    users_data["users"][user_id] = user_info
    save_users(users_data)
    
    welcome_message = f"""👋 Привет, {user_name}!

Я ZeroDayWatchBot - твой помощник в мире кибербезопасности!

Я слежу за уязвимостями из официальной базы NIST.

Что я умею:
🔍 Показывать уязвимости за неделю
📊 Показывать статистику

Просто нажми на кнопку ниже!"""

    button_layout = [
        [KeyboardButton("🔍 Уязвимости за неделю")],
        [KeyboardButton("📊 Статистика")]
    ]
    keyboard = ReplyKeyboardMarkup(button_layout, resize_keyboard=True)
    
    await update.message.reply_text(welcome_message, reply_markup=keyboard)

# Команда /latest
async def latest_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.message.from_user
    users_data = load_users()
    user_id = str(user.id)
    
    if user_id in users_data["users"]:
        users_data["users"][user_id]["last_activity"] = datetime.now().isoformat()
        save_users(users_data)
    
    await context.bot.send_chat_action(chat_id=update.effective_chat.id, action="typing")
    
    vulnerabilities_info = get_vulnerabilities_from_nist()
    await update.message.reply_text(vulnerabilities_info, parse_mode='HTML')

# Команда /stats
async def stats_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    users_data = load_users()
    total_users_count = len(users_data["users"])
    
    active_users_list = []
    for user_info in users_data["users"].values():
        last_active = user_info.get("last_activity", "")
        if last_active:
            active_users_list.append(user_info)
    
    active_users_list.sort(key=lambda x: x.get("last_activity", ""), reverse=True)
    top_active_users = active_users_list[:5]
    
    stats_text = f"""📊 СТАТИСТИКА БОТА:

👥 Всего пользователей: {total_users_count}

🏆 Самые активные пользователи:"""
    
    for i, user_info in enumerate(top_active_users, 1):
        user_name = user_info.get("first_name", "Неизвестно")        
        stats_text += f"\n{i}. {user_name} "
    
    stats_text += f"\n\n🕒 Статистика на: {datetime.now().strftime('%d.%m.%Y %H:%M')}"
    await update.message.reply_text(stats_text)

# Команда /help
async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    help_text = """🆘 Помощь по боту:

Я помогаю следить за уязвимостями в программном обеспечении.

📋 Команды:
/start - начать работу
/latest - уязвимости за последнюю неделю
/stats - статистика бота
/help - эта справка

🔗 Все уязвимости содержат ссылки на официальную страницу с полной информацией.

Будь в безопасности! 🛡️"""
    
    await update.message.reply_text(help_text)

# Обработка кнопок
async def handle_button_press(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.message.from_user
    button_text = update.message.text
    
    users_data = load_users()
    user_id = str(user.id)
    
    if user_id in users_data["users"]:
        users_data["users"][user_id]["last_activity"] = datetime.now().isoformat()
        save_users(users_data)
    
    if button_text == "🔍 Уязвимости за неделю":
        await latest_command(update, context)
    elif button_text == "📊 Статистика":
        await stats_command(update, context)
    else:
        await update.message.reply_text("Пожалуйста, используйте кнопки ниже 👇")

# Главная функция
def main():
    bot_application = Application.builder().token(API_TOKEN).build()

    bot_application.add_handler(CommandHandler("start", start_command))
    bot_application.add_handler(CommandHandler("latest", latest_command))
    bot_application.add_handler(CommandHandler("stats", stats_command))
    bot_application.add_handler(CommandHandler("help", help_command))
    
    bot_application.add_handler(MessageHandler(filters.Text([
        "🔍 Уязвимости за неделю",
        "📊 Статистика"
    ]), handle_button_press))
    
    bot_application.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_button_press))

    print("🤖 Бот запускается...")
    print("✅ Бот успешно запущен!")
    print("🛑 Для остановки нажмите Ctrl+C")
    
    bot_application.run_polling()

if __name__ == '__main__':
    main()