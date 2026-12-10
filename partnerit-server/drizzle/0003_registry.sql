CREATE TABLE "registry_download" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL,
	"device_id" text NOT NULL,
	"system_id" text NOT NULL,
	"at" timestamp DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "registry_address" (
	"host_id" text NOT NULL,
	"address" text NOT NULL,
	"first_seen_at" timestamp NOT NULL,
	"last_seen_at" timestamp NOT NULL,
	CONSTRAINT "registry_address_host_id_address_pk" PRIMARY KEY("host_id","address")
);
--> statement-breakpoint
CREATE TABLE "registry_fingerprint" (
	"host_id" text NOT NULL,
	"kind" text NOT NULL,
	"value" text NOT NULL,
	"algorithm" text,
	CONSTRAINT "registry_fingerprint_host_id_kind_value_pk" PRIMARY KEY("host_id","kind","value")
);
--> statement-breakpoint
CREATE TABLE "registry_host" (
	"host_id" text PRIMARY KEY NOT NULL,
	"machine_name" text,
	"name_at" timestamp NOT NULL,
	"name_item" bigint NOT NULL,
	"system_id" text,
	"placed_at" timestamp NOT NULL,
	"placed_item" bigint NOT NULL,
	"first_seen_at" timestamp NOT NULL,
	"last_seen_at" timestamp NOT NULL,
	"last_seen_item" bigint NOT NULL,
	"last_seen_user_id" text NOT NULL,
	"last_seen_device_id" text NOT NULL
);
--> statement-breakpoint
CREATE TABLE "registry_system" (
	"system_id" text PRIMARY KEY NOT NULL,
	"name" text,
	"name_rank" integer NOT NULL,
	"name_at" timestamp NOT NULL,
	"name_item" bigint NOT NULL,
	"prefix" text,
	"area" text,
	"created_by" text,
	"created_user_id" text,
	"created_device_id" text,
	"adopted" boolean DEFAULT false NOT NULL,
	"created_rank" integer NOT NULL,
	"created_at" timestamp NOT NULL,
	"created_item" bigint NOT NULL,
	"first_seen_at" timestamp NOT NULL,
	"last_seen_at" timestamp NOT NULL
);
--> statement-breakpoint
CREATE INDEX "registry_download_at_idx" ON "registry_download" USING btree ("at");--> statement-breakpoint
CREATE INDEX "registry_download_system_idx" ON "registry_download" USING btree ("system_id");--> statement-breakpoint
CREATE INDEX "registry_fingerprint_value_idx" ON "registry_fingerprint" USING btree ("kind","value");--> statement-breakpoint
CREATE INDEX "registry_host_system_idx" ON "registry_host" USING btree ("system_id");--> statement-breakpoint
CREATE INDEX "registry_system_prefix_idx" ON "registry_system" USING btree ("prefix");