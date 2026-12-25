SELECT 'CREATE DATABASE electronics_shop'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'electronics_shop')
\gexec
\connect electronics_shop

BEGIN;
CREATE TABLE IF NOT EXISTS public.suppliers (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (btrim(name) <> ''),
    email text NOT NULL UNIQUE,
    city text NOT NULL
);

CREATE TABLE IF NOT EXISTS public.products (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sku text NOT NULL UNIQUE,
    name text NOT NULL CHECK (btrim(name) <> ''),
    price numeric(12,2) NOT NULL CHECK (price > 0),
    stock integer NOT NULL DEFAULT 0 CHECK (stock >= 0),
    supplier_id bigint NOT NULL REFERENCES public.suppliers(id) ON DELETE RESTRICT
);

-- Добавляем стартовые данные один раз. При повторном запуске сохраняем изменения пользователя.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_description
                   WHERE objoid = 'public.products'::regclass
                     AND classoid = 'pg_class'::regclass AND objsubid = 0) THEN
        INSERT INTO public.suppliers (name,email,city) VALUES
            ('ТехноПоставка','sales@technosupply.example','Москва'),
            ('Север Электроникс','orders@nord-electronics.example','Санкт-Петербург'),
            ('Вектор Компонент','info@vectorparts.example','Казань')
        ON CONFLICT DO NOTHING;

        INSERT INTO public.products (sku,name,price,stock,supplier_id)
        SELECT p.sku,p.name,p.price,p.stock,s.id
        FROM (VALUES
            ('MON-27','Монитор 27 дюймов',18990.00,12,'sales@technosupply.example'),
            ('SSD-1TB','SSD 1 ТБ',6990.00,28,'orders@nord-electronics.example'),
            ('USB-C-65','Зарядное устройство USB-C 65 Вт',3490.00,34,'info@vectorparts.example')
        ) AS p(sku,name,price,stock,email)
        JOIN public.suppliers s ON s.email=p.email
        ON CONFLICT DO NOTHING;

        COMMENT ON TABLE public.products IS 'Товары магазина электроники. Стартовые данные загружены.';
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO coursework_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.products, public.suppliers TO coursework_app;
COMMIT;
