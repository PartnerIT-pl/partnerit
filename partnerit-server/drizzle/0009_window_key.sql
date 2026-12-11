CREATE TABLE "window_key" (
	"id" text PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL,
	"public_key" text NOT NULL,
	"first_login_device" text NOT NULL,
	"first_login_at" timestamp DEFAULT now() NOT NULL,
	"last_used_at" timestamp,
	"revoked_at" timestamp,
	"revoked_by" text
);
--> statement-breakpoint
CREATE UNIQUE INDEX "window_key_user_key_idx" ON "window_key" USING btree ("user_id","public_key");