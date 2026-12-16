ALTER TABLE "kb_note" ADD COLUMN "revision" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "kb_note" ADD COLUMN "edited_at" timestamp;--> statement-breakpoint
ALTER TABLE "kb_note" ADD COLUMN "deleted_at" timestamp;