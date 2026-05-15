# Контрольная работа 3 

## Технологии

- FastAPI
- PassLib (bcrypt) – хеширование паролей
- JWT (python-jose) – токены доступа
- SlowAPI – ограничение частоты запросов
- Pydantic – валидация данных
- python-dotenv – управление переменными окружения
- SQLite (в заданиях 8.1, 8.2) – работа без ORM

## Установка и запуск основного приложения (6.2 – 7.1)

1. Клонируйте репозиторий и перейдите в корневую папку.
2. Создайте виртуальное окружение:
   ```bash
   python -m venv venv
   source venv/bin/activate   # Linux/Mac
   venv\Scripts\activate      # Windows