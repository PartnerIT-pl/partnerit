CREATE TABLE "registry_system_deleted" (
	"system_id" text PRIMARY KEY NOT NULL,
	"deleted_at" timestamp NOT NULL,
	"deleted_item" bigint NOT NULL,
	"deleted_user_id" text,
	"deleted_device_id" text
);
