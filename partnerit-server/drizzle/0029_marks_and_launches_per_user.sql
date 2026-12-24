-- Both tables are read models: they are emptied here and filled again from the stored items (MODELS_VERSION rose with this migration).
DELETE FROM "kb_fact_gone";--> statement-breakpoint
DELETE FROM "registry_launch_workspace";--> statement-breakpoint
ALTER TABLE "kb_fact_gone" DROP CONSTRAINT "kb_fact_gone_pkey";--> statement-breakpoint
ALTER TABLE "registry_launch_workspace" DROP CONSTRAINT "registry_launch_workspace_pkey";--> statement-breakpoint
ALTER TABLE "kb_fact_gone" ADD COLUMN "user_id" text NOT NULL;--> statement-breakpoint
ALTER TABLE "registry_launch_workspace" ADD COLUMN "user_id" text NOT NULL;--> statement-breakpoint
ALTER TABLE "kb_fact_gone" ADD CONSTRAINT "kb_fact_gone_fact_id_user_id_pk" PRIMARY KEY("fact_id","user_id");--> statement-breakpoint
ALTER TABLE "registry_launch_workspace" ADD CONSTRAINT "registry_launch_workspace_conversation_user_id_pk" PRIMARY KEY("conversation","user_id");
