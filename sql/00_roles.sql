-- psql variables are quoted as SQL literals, never interpolated into raw SQL.
DO $$ BEGIN CREATE ROLE coursework_app LOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE coursework_logger LOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE coursework_executor NOLOGIN NOSUPERUSER NOBYPASSRLS; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
ALTER ROLE coursework_app PASSWORD :'app_password';
ALTER ROLE coursework_logger PASSWORD :'log_password';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
