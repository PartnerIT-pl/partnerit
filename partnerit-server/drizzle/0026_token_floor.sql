CREATE TABLE "token_floor" (
	"user_id" text PRIMARY KEY NOT NULL,
	"valid_from" timestamp NOT NULL
);
--> statement-breakpoint
ALTER TABLE "window_key" ADD COLUMN "last_login_at" timestamp DEFAULT now() NOT NULL;