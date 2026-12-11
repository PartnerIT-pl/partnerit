ALTER TABLE "device" ADD COLUMN "host" text;--> statement-breakpoint
ALTER TABLE "device" ADD COLUMN "account" text;--> statement-breakpoint
ALTER TABLE "audit_record" ADD COLUMN "core" jsonb;