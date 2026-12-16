ALTER TABLE "audit_record" ADD COLUMN "server_ref" text;--> statement-breakpoint
CREATE INDEX "audit_server_idx" ON "audit_record" USING btree ("server_ref");