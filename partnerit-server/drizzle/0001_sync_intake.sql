CREATE TABLE "sync_flag" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"kind" text NOT NULL,
	"device_id" text NOT NULL,
	"user_id" text NOT NULL,
	"stream" text NOT NULL,
	"number" bigint NOT NULL,
	"fingerprint" text DEFAULT '' NOT NULL,
	"detail" jsonb NOT NULL,
	"created_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "sync_item" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"device_id" text NOT NULL,
	"user_id" text NOT NULL,
	"stream" text NOT NULL,
	"number" bigint NOT NULL,
	"sha256" text NOT NULL,
	"received_at" timestamp DEFAULT now() NOT NULL,
	"kind" text,
	"subject" text,
	"object" text,
	"payload" jsonb,
	"rejected_rule" text
);
--> statement-breakpoint
CREATE TABLE "sync_stream" (
	"device_id" text NOT NULL,
	"stream" text NOT NULL,
	"last_number" bigint DEFAULT 0 NOT NULL,
	"last_hash" text,
	"updated_at" timestamp DEFAULT now() NOT NULL,
	CONSTRAINT "sync_stream_device_id_stream_pk" PRIMARY KEY("device_id","stream")
);
--> statement-breakpoint
CREATE UNIQUE INDEX "sync_flag_item_kind_uidx" ON "sync_flag" USING btree ("device_id","stream","number","kind","fingerprint");--> statement-breakpoint
CREATE INDEX "sync_flag_created_idx" ON "sync_flag" USING btree ("created_at");--> statement-breakpoint
CREATE UNIQUE INDEX "sync_item_device_stream_number_uidx" ON "sync_item" USING btree ("device_id","stream","number");--> statement-breakpoint
CREATE INDEX "sync_item_stream_subject_idx" ON "sync_item" USING btree ("stream","subject","object");--> statement-breakpoint
CREATE INDEX "sync_item_user_received_idx" ON "sync_item" USING btree ("user_id","received_at");