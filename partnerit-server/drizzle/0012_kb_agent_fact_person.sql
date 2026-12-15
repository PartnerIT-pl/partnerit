ALTER TABLE "kb_agent_fact" ADD COLUMN "person" boolean DEFAULT false NOT NULL;--> statement-breakpoint
UPDATE "kb_agent_fact" SET "person" = true WHERE "author" LIKE 'user:%';--> statement-breakpoint
ALTER TABLE "kb_agent_fact" DROP CONSTRAINT "kb_agent_fact_host_id_system_id_key_pk";--> statement-breakpoint
ALTER TABLE "kb_agent_fact" ADD CONSTRAINT "kb_agent_fact_host_id_system_id_key_person_pk" PRIMARY KEY("host_id","system_id","key","person");
