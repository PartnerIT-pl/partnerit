CREATE TABLE "registry_authority" (
	"host_id" text NOT NULL,
	"authority" text NOT NULL,
	CONSTRAINT "registry_authority_host_id_authority_pk" PRIMARY KEY("host_id","authority")
);
--> statement-breakpoint
CREATE TABLE "registry_production" (
	"host_id" text NOT NULL,
	"system_id" text NOT NULL,
	"mark" text,
	"at" timestamp NOT NULL,
	"item" bigint NOT NULL,
	CONSTRAINT "registry_production_host_id_system_id_pk" PRIMARY KEY("host_id","system_id")
);
--> statement-breakpoint
CREATE TABLE "registry_scope" (
	"host_id" text NOT NULL,
	"system_id" text NOT NULL,
	"namespaces" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"regions" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"tags" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"at" timestamp NOT NULL,
	"item" bigint NOT NULL,
	CONSTRAINT "registry_scope_host_id_system_id_pk" PRIMARY KEY("host_id","system_id")
);
--> statement-breakpoint
ALTER TABLE "registry_host" ADD COLUMN "kind" text DEFAULT 'host' NOT NULL;--> statement-breakpoint
ALTER TABLE "registry_host" ADD COLUMN "provider" text;--> statement-breakpoint
ALTER TABLE "registry_host" ADD COLUMN "kind_at" timestamp;--> statement-breakpoint
ALTER TABLE "registry_host" ADD COLUMN "kind_item" bigint;--> statement-breakpoint
ALTER TABLE "registry_placement" ADD COLUMN "ended_at" timestamp;--> statement-breakpoint
ALTER TABLE "registry_placement" ADD COLUMN "ended_item" bigint;--> statement-breakpoint
CREATE INDEX "registry_production_system_idx" ON "registry_production" USING btree ("system_id");--> statement-breakpoint
CREATE INDEX "registry_scope_system_idx" ON "registry_scope" USING btree ("system_id");