# Secure Auth Microservice

Готовый микросервис аутентификации для лабораторной работы.

## Что реализовано
- Регистрация и вход
- Хеширование паролей через bcryptjs
- Ограничение входа: 3 попытки в минуту
- JWT access token с временем жизни 15 минут
- Ролевая модель: user / moderator / admin
- Middleware для проверки JWT и ролей
- Запрет параллельных сессий
- Логирование всех попыток входа
- Экранирование пользовательских данных в ответах
- Восстановление пароля через одноразовый токен
- Refresh token для обновления access token

## Установка
```bash
npm install
copy .env.example .env
npm start
```

## Маршруты
POST /register
POST /login
POST /refresh
POST /logout
GET /profile
GET /moderator
GET /admin
POST /password-reset/request
POST /password-reset/confirm
GET /users
