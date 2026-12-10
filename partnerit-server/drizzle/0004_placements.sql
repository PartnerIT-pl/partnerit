CREATE TABLE "registry_placement" (
	"host_id" text NOT NULL,
	"system_id" text NOT NULL,
	"assigned" boolean NOT NULL,
	"at" timestamp NOT NULL,
	"item" bigint NOT NULL,
	CONSTRAINT "registry_placement_host_id_system_id_pk" PRIMARY KEY("host_id","system_id")
);
--> statement-breakpoint
DROP INDEX "kb_host_system_idx";--> statement-breakpoint
DROP INDEX "registry_host_system_idx";--> statement-breakpoint
CREATE INDEX "registry_placement_system_idx" ON "registry_placement" USING btree ("system_id");--> statement-breakpoint
ALTER TABLE "kb_host" DROP COLUMN "system_id";--> statement-breakpoint
ALTER TABLE "kb_host" DROP COLUMN "placed_at";--> statement-breakpoint
ALTER TABLE "kb_host" DROP COLUMN "placed_item";--> statement-breakpoint
ALTER TABLE "registry_host" DROP COLUMN "system_id";--> statement-breakpoint
ALTER TABLE "registry_host" DROP COLUMN "placed_at";--> statement-breakpoint
ALTER TABLE "registry_host" DROP COLUMN "placed_item";