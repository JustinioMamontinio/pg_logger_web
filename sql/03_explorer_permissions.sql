-- Редактор работает с правами текущей роли. Разрешаем чтение и изменение двух таблиц.
-- RLS, CHECK, FK, EXCLUDE и триггеры продолжают действовать. Запись в таблицы журнала закрыта.
BEGIN;
GRANT SELECT,INSERT,UPDATE,DELETE ON app_data.customers,app_data.reservations TO coursework_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA app_data TO coursework_app;
COMMIT;
