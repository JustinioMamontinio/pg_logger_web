-- Optional example: demonstrates generic CRUD without customer-specific fields/functions.
BEGIN;
CREATE SCHEMA IF NOT EXISTS demo;
CREATE TABLE IF NOT EXISTS demo.inventory (
 warehouse TEXT NOT NULL,
 sku TEXT NOT NULL,
 title TEXT NOT NULL,
 quantity INTEGER NOT NULL DEFAULT 0 CHECK(quantity>=0),
 price NUMERIC(12,2) CHECK(price>=0),
 active BOOLEAN DEFAULT true,
 attributes JSONB,
 updated_at TIMESTAMPTZ DEFAULT now(),
 PRIMARY KEY(warehouse,sku)
);
INSERT INTO demo.inventory(warehouse,sku,title,quantity,price,attributes)
VALUES('Основной','DEMO-001','Демонстрационный товар',12,1499.90,'{"color":"blue"}')
ON CONFLICT DO NOTHING;
GRANT USAGE ON SCHEMA demo TO coursework_app;
GRANT SELECT,INSERT,UPDATE,DELETE ON demo.inventory TO coursework_app;
COMMIT;
