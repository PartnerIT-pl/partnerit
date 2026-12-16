CREATE TABLE "registry_host_deleted" (
	"host_id" text PRIMARY KEY NOT NULL,
	"deleted_at" timestamp NOT NULL,
	"deleted_item" bigint NOT NULL,
	"deleted_user_id" text,
	"deleted_device_id" text
);
--> statement-breakpoint
ALTER TABLE "registry_host" ADD COLUMN "given_name" text;--> statement-breakpoint
ALTER TABLE "registry_host" ADD COLUMN "given_name_at" timestamp;--> statement-breakpoint
ALTER TABLE "registry_host" ADD COLUMN "given_name_item" bigint;--> statement-breakpoint
ALTER TABLE "registry_system" ADD COLUMN "prefix_at" timestamp;--> statement-breakpoint
ALTER TABLE "registry_system" ADD COLUMN "prefix_item" bigint;--> statement-breakpoint
ALTER TABLE "registry_system" ADD COLUMN "area_at" timestamp;--> statement-breakpoint
ALTER TABLE "registry_system" ADD COLUMN "area_item" bigint;