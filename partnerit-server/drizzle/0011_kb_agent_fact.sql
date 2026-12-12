CREATE TABLE "kb_agent_fact" (
	"host_id" text NOT NULL,
	"system_id" text NOT NULL,
	"key" text NOT NULL,
	"fact_id" text NOT NULL,
	"item_id" bigint NOT NULL,
	"device_id" text NOT NULL,
	"user_id" text NOT NULL,
	"subject" text,
	"value" jsonb,
	"basis" text NOT NULL,
	"channel" text NOT NULL,
	"session" text,
	"author" text NOT NULL,
	"recorded_at" timestamp NOT NULL,
	CONSTRAINT "kb_agent_fact_host_id_system_id_key_pk" PRIMARY KEY("host_id","system_id","key")
);
--> statement-breakpoint
CREATE INDEX "kb_agent_fact_system_idx" ON "kb_agent_fact" USING btree ("system_id");--> statement-breakpoint
CREATE INDEX "kb_agent_fact_user_idx" ON "kb_agent_fact" USING btree ("user_id");