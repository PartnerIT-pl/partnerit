CREATE TABLE "audit_record" (
	"device_id" text NOT NULL,
	"number" bigint NOT NULL,
	"user_id" text NOT NULL,
	"received_at" timestamp NOT NULL,
	"seq" bigint,
	"ts" timestamp,
	"kind" text,
	"who_user" text,
	"conversation" text,
	"system_ref" text,
	"host_ref" text,
	"session_ref" text,
	"tool" text,
	"outcome" text,
	"hash" text,
	"withheld" text,
	"rejected_rule" text,
	CONSTRAINT "audit_record_device_id_number_pk" PRIMARY KEY("device_id","number")
);
--> statement-breakpoint
CREATE TABLE "beads_database" (
	"device_id" text NOT NULL,
	"database_id" text NOT NULL,
	"user_id" text NOT NULL,
	"system_id" text,
	"scope" text,
	"prefix" text,
	"project_id" text,
	"last_seq" bigint,
	"last_export_id" text,
	"updated_at" timestamp NOT NULL,
	CONSTRAINT "beads_database_device_id_database_id_pk" PRIMARY KEY("device_id","database_id")
);
--> statement-breakpoint
CREATE TABLE "beads_issue" (
	"device_id" text NOT NULL,
	"database_id" text NOT NULL,
	"issue_id" text NOT NULL,
	"user_id" text NOT NULL,
	"system_id" text,
	"prefix" text,
	"title" text,
	"status" text,
	"priority" integer,
	"issue_type" text,
	"assignee" text,
	"labels" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"created_by" text,
	"created_at" timestamp,
	"updated_at" timestamp,
	"closed_at" timestamp,
	"deleted" boolean DEFAULT false NOT NULL,
	"last_seq" bigint,
	CONSTRAINT "beads_issue_device_id_database_id_issue_id_pk" PRIMARY KEY("device_id","database_id","issue_id")
);
--> statement-breakpoint
CREATE TABLE "incident" (
	"device_id" text NOT NULL,
	"incident_id" text NOT NULL,
	"user_id" text NOT NULL,
	"number" bigint DEFAULT 0 NOT NULL,
	"received_at" timestamp NOT NULL,
	"detected_at" timestamp,
	"route" text,
	"rule" text,
	"secret_type" text,
	"who_user" text,
	"conversation" text,
	"system_ref" text,
	"host_ref" text,
	"session_ref" text,
	"origin_kind" text,
	"tool" text,
	"occurrences" integer DEFAULT 1 NOT NULL,
	"reach_model" text,
	"reach_host" text,
	"reach_disk" text,
	"state" text DEFAULT 'open' NOT NULL,
	"decided_by" text,
	"decided_at" timestamp,
	"state_number" bigint DEFAULT 0 NOT NULL,
	"rejected_rule" text,
	CONSTRAINT "incident_device_id_incident_id_pk" PRIMARY KEY("device_id","incident_id")
);
--> statement-breakpoint
CREATE TABLE "kb_document_version" (
	"device_id" text NOT NULL,
	"number" bigint NOT NULL,
	"item_id" bigint NOT NULL,
	"user_id" text NOT NULL,
	"system_id" text NOT NULL,
	"document_id" text NOT NULL,
	"at" timestamp NOT NULL,
	"sha256" text,
	"bytes" bigint,
	CONSTRAINT "kb_document_version_device_id_number_pk" PRIMARY KEY("device_id","number")
);
--> statement-breakpoint
CREATE TABLE "kb_fact" (
	"fact_id" text PRIMARY KEY NOT NULL,
	"item_id" bigint NOT NULL,
	"device_id" text NOT NULL,
	"user_id" text NOT NULL,
	"system_id" text NOT NULL,
	"host_id" text NOT NULL,
	"key" text NOT NULL,
	"value" jsonb,
	"collector" text,
	"command" text,
	"collected_at" timestamp NOT NULL,
	"confidence" text,
	"supersedes" text,
	"gone_at" timestamp
);
--> statement-breakpoint
CREATE TABLE "kb_host" (
	"host_id" text PRIMARY KEY NOT NULL,
	"system_id" text NOT NULL,
	"placed_at" timestamp NOT NULL,
	"placed_item" bigint NOT NULL,
	"first_seen_at" timestamp NOT NULL,
	"last_seen_at" timestamp NOT NULL
);
--> statement-breakpoint
CREATE TABLE "kb_note" (
	"note_id" text PRIMARY KEY NOT NULL,
	"item_id" bigint NOT NULL,
	"device_id" text NOT NULL,
	"user_id" text NOT NULL,
	"system_id" text NOT NULL,
	"document_id" text NOT NULL,
	"kind" text,
	"text" text,
	"basis" text,
	"author" text,
	"created_at" timestamp NOT NULL,
	"refs" jsonb DEFAULT '[]'::jsonb NOT NULL
);
--> statement-breakpoint
CREATE TABLE "kb_system" (
	"system_id" text PRIMARY KEY NOT NULL,
	"first_seen_at" timestamp NOT NULL,
	"last_seen_at" timestamp NOT NULL
);
--> statement-breakpoint
CREATE TABLE "kb_system_user" (
	"system_id" text NOT NULL,
	"user_id" text NOT NULL,
	CONSTRAINT "kb_system_user_system_id_user_id_pk" PRIMARY KEY("system_id","user_id")
);
--> statement-breakpoint
CREATE TABLE "read_model_state" (
	"name" text PRIMARY KEY NOT NULL,
	"version" integer NOT NULL,
	"rebuilt_at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE INDEX "audit_ts_idx" ON "audit_record" USING btree ("ts");--> statement-breakpoint
CREATE INDEX "audit_kind_idx" ON "audit_record" USING btree ("kind");--> statement-breakpoint
CREATE INDEX "audit_who_idx" ON "audit_record" USING btree ("who_user");--> statement-breakpoint
CREATE INDEX "audit_conversation_idx" ON "audit_record" USING btree ("conversation");--> statement-breakpoint
CREATE INDEX "audit_system_idx" ON "audit_record" USING btree ("system_ref");--> statement-breakpoint
CREATE INDEX "audit_host_idx" ON "audit_record" USING btree ("host_ref");--> statement-breakpoint
CREATE INDEX "audit_session_idx" ON "audit_record" USING btree ("session_ref");--> statement-breakpoint
CREATE INDEX "audit_outcome_idx" ON "audit_record" USING btree ("outcome");--> statement-breakpoint
CREATE INDEX "audit_user_idx" ON "audit_record" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "beads_database_system_idx" ON "beads_database" USING btree ("system_id");--> statement-breakpoint
CREATE INDEX "beads_issue_system_idx" ON "beads_issue" USING btree ("system_id");--> statement-breakpoint
CREATE INDEX "beads_issue_status_idx" ON "beads_issue" USING btree ("status");--> statement-breakpoint
CREATE INDEX "beads_issue_priority_idx" ON "beads_issue" USING btree ("priority");--> statement-breakpoint
CREATE INDEX "beads_issue_assignee_idx" ON "beads_issue" USING btree ("assignee");--> statement-breakpoint
CREATE INDEX "beads_issue_updated_idx" ON "beads_issue" USING btree ("updated_at");--> statement-breakpoint
CREATE INDEX "beads_issue_user_idx" ON "beads_issue" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "incident_detected_idx" ON "incident" USING btree ("detected_at");--> statement-breakpoint
CREATE INDEX "incident_state_idx" ON "incident" USING btree ("state");--> statement-breakpoint
CREATE INDEX "incident_rule_idx" ON "incident" USING btree ("rule");--> statement-breakpoint
CREATE INDEX "incident_route_idx" ON "incident" USING btree ("route");--> statement-breakpoint
CREATE INDEX "incident_who_idx" ON "incident" USING btree ("who_user");--> statement-breakpoint
CREATE INDEX "incident_system_idx" ON "incident" USING btree ("system_ref");--> statement-breakpoint
CREATE INDEX "incident_user_idx" ON "incident" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "kb_document_version_doc_idx" ON "kb_document_version" USING btree ("document_id","at");--> statement-breakpoint
CREATE INDEX "kb_document_version_system_idx" ON "kb_document_version" USING btree ("system_id");--> statement-breakpoint
CREATE INDEX "kb_fact_host_key_idx" ON "kb_fact" USING btree ("host_id","key");--> statement-breakpoint
CREATE INDEX "kb_fact_system_idx" ON "kb_fact" USING btree ("system_id");--> statement-breakpoint
CREATE INDEX "kb_fact_user_idx" ON "kb_fact" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "kb_host_system_idx" ON "kb_host" USING btree ("system_id");--> statement-breakpoint
CREATE INDEX "kb_note_document_idx" ON "kb_note" USING btree ("document_id");--> statement-breakpoint
CREATE INDEX "kb_note_system_idx" ON "kb_note" USING btree ("system_id");--> statement-breakpoint
CREATE INDEX "sync_item_beads_issue_idx" ON "sync_item" USING btree ("device_id","subject",("payload"->>'issue_id')) WHERE "sync_item"."stream" = 'beads';