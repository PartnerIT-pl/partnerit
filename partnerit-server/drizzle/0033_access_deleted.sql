CREATE TABLE "kb_access_deleted" (
	"user_id" text NOT NULL,
	"host_id" text NOT NULL,
	"protocol" text NOT NULL,
	"entry" text NOT NULL,
	"deleted_at" timestamp NOT NULL,
	CONSTRAINT "kb_access_deleted_user_id_host_id_protocol_entry_pk" PRIMARY KEY("user_id","host_id","protocol","entry")
);
--> statement-breakpoint
CREATE INDEX "kb_access_deleted_host_idx" ON "kb_access_deleted" USING btree ("host_id");