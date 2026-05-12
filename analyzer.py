# analyzer.py - Система обнаружения атак внедрения кода
import re

print("=" * 60)
print("СИСТЕМА ОБНАРУЖЕНИЯ АТАК ВНЕДРЕНИЯ ВРЕДОНОСНОГО КОДА")
print("=" * 60)
print()

def calculate_score(payload):
    """Подсчёт баллов подозрительности запроса"""
    score = 0
    
    # Признаки SQL-инъекций
    sql_patterns = [
        r"(\bunion\b.*\bselect\b)",
        r"(\bor\b\s+[\d'\"]+\s*=\s*[\d'\"]+)",
        r"(\bselect\b.*\bfrom\b)",
        r"(\binsert\b.*\binto\b)",
        r"(\bdrop\b.*\btable\b)",
        r"('--|#|/\*|\*/)",
    ]
    for pattern in sql_patterns:
        if re.search(pattern, payload, re.IGNORECASE):
            score += 2
    
    # Признаки XSS
    xss_patterns = [
        r"(<\s*script[^>]*>)",
        r"(javascript\s*:)",
        r"(on\w+\s*=)",
        r"(document\.(cookie|write|location))"
    ]
    for pattern in xss_patterns:
        if re.search(pattern, payload, re.IGNORECASE):
            score += 2
    
    # Общие признаки
    if "'" in payload or '"' in payload:
        score += 1
    if ";" in payload or "--" in payload:
        score += 1
    
    return score

def detect_attack(payload, threshold=4):
    """Основная функция обнаружения"""
    score = calculate_score(payload)
    if score >= threshold:
        return f"⚠️ АТАКА ОБНАРУЖЕНА (баллы: {score})"
    else:
        return f"✓ Запрос безопасен (баллы: {score})"

# Тестовые примеры
test_cases = [
    ("id=1", "Нормальный запрос"),
    ("id=1 OR 1=1", "SQL-инъекция (Boolean-based)"),
    ("id=1 UNION SELECT username,password FROM users", "SQL-инъекция (UNION-based)"),
    ("search=<script>alert('XSS')</script>", "XSS-атака"),
    ("login=admin'--", "SQL-инъекция (комментарий)"),
    ("name=Иван Петров", "Нормальный запрос (кириллица)"),
]

print("ТЕСТИРОВАНИЕ СИСТЕМЫ:")
print("-" * 60)

for payload, description in test_cases:
    result = detect_attack(payload)
    print(f"\n📋 Тест: {description}")
    print(f"   Запрос: {payload}")
    print(f"   Результат: {result}")
    print("-" * 60)

print("\n✅ Тестирование завершено!")
print("\n💡 Интерактивный режим (введите 'exit' для выхода):")

while True:
    user_input = input("\nВведите запрос для анализа: ")
    if user_input.lower() == 'exit':
        break
    if user_input.strip():
        result = detect_attack(user_input)
        print(f"   → {result}")