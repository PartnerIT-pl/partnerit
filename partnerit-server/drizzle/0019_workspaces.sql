CREATE TABLE "registry_launch_workspace" (
	"conversation" text PRIMARY KEY NOT NULL,
	"workspace_id" text NOT NULL,
	"at" timestamp NOT NULL,
	"item" bigint NOT NULL
);
--> statement-breakpoint
CREATE TABLE "registry_workspace" (
	"workspace_id" text PRIMARY KEY NOT NULL,
	"name" text,
	"name_at" timestamp NOT NULL,
	"name_item" bigint NOT NULL,
	"parent_id" text,
	"parent_at" timestamp NOT NULL,
	"parent_item" bigint NOT NULL,
	"created_by" text,
	"created_user_id" text,
	"created_device_id" text,
	"created_at" timestamp,
	"created_item" bigint
);
--> statement-breakpoint
CREATE TABLE "registry_workspace_deleted" (
	"workspace_id" text PRIMARY KEY NOT NULL,
	"moved_to" text,
	"deleted_at" timestamp NOT NULL,
	"deleted_item" bigint NOT NULL,
	"deleted_user_id" text,
	"deleted_device_id" text
);
--> statement-breakpoint
ALTER TABLE "registry_host" ADD COLUMN "workspace_id" text;--> statement-breakpoint
ALTER TABLE "registry_host" ADD COLUMN "workspace_at" timestamp;--> statement-breakpoint
ALTER TABLE "registry_host" ADD COLUMN "workspace_item" bigint;--> statement-breakpoint
ALTER TABLE "registry_system" ADD COLUMN "workspace_id" text;--> statement-breakpoint
ALTER TABLE "registry_system" ADD COLUMN "workspace_at" timestamp;--> statement-breakpoint
ALTER TABLE "registry_system" ADD COLUMN "workspace_item" bigint;--> statement-breakpoint
CREATE INDEX "registry_launch_workspace_idx" ON "registry_launch_workspace" USING btree ("workspace_id");--> statement-breakpoint
CREATE INDEX "registry_host_workspace_idx" ON "registry_host" USING btree ("workspace_id");--> statement-breakpoint
CREATE INDEX "registry_system_workspace_idx" ON "registry_system" USING btree ("workspace_id");