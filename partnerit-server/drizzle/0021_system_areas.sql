-- A system is in several system groups (areas): the single "area" becomes the list "areas". An existing group becomes a
-- one-item list, so the data of a server before v0.2.11 survives; the read models are also rebuilt from the stored items
-- (MODELS_VERSION 20), whose old "area" the fold reads the same way.
ALTER TABLE "registry_system" ADD COLUMN "areas" text[] DEFAULT '{}'::text[] NOT NULL;--> statement-breakpoint
UPDATE "registry_system" SET "areas" = ARRAY["area"] WHERE "area" IS NOT NULL AND "area" <> '';--> statement-breakpoint
ALTER TABLE "registry_system" DROP COLUMN "area";
