-- The generic editor uses invoker rights. Grant CRUD on both stand tables;
-- RLS, CHECK, FK, EXCLUDE and triggers continue to apply. No log-table writes.
BEGIN;
GRANT SELECT,INSERT,UPDATE,DELETE ON app_data.customers,app_data.reservations TO coursework_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA app_data TO coursework_app;
COMMIT;
