CREATE TABLE "deletion_accepted" (
	"kind" text NOT NULL,
	"record_id" text NOT NULL,
	CONSTRAINT "deletion_accepted_kind_record_id_pk" PRIMARY KEY("kind","record_id")
);
--> statement-breakpoint
ALTER TABLE "registry_workspace" ADD COLUMN "owner_user_id" text;--> statement-breakpoint
ALTER TABLE "registry_workspace" ADD COLUMN "owner_item" bigint;
--> statement-breakpoint
-- Every deletion stored so far was folded by a version in which any user's deletion was for everybody: it stays so.
INSERT INTO "deletion_accepted" ("kind", "record_id")
SELECT DISTINCT CASE "kind" WHEN 'system_deleted' THEN 'system' ELSE 'host' END, "subject"
FROM "sync_item"
WHERE "stream" = 'registry' AND "kind" IN ('system_deleted', 'host_deleted') AND "subject" IS NOT NULL AND "rejected_rule" IS NULL
ON CONFLICT DO NOTHING;
