ALTER TABLE "kb_note" DROP CONSTRAINT "kb_note_pkey";--> statement-breakpoint
ALTER TABLE "kb_note" ADD CONSTRAINT "kb_note_note_id_user_id_pk" PRIMARY KEY("note_id","user_id");
