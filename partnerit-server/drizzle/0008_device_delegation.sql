CREATE TABLE "device_delegation" (
	"id" text PRIMARY KEY NOT NULL,
	"from_client_id" text NOT NULL,
	"to_client_id" text NOT NULL,
	"user_id" text NOT NULL,
	"code_hash" text NOT NULL,
	"session_id" text NOT NULL,
	"created_at" timestamp DEFAULT now() NOT NULL,
	"redeemed_at" timestamp
);
--> statement-breakpoint
CREATE INDEX "device_delegation_from_idx" ON "device_delegation" USING btree ("from_client_id");--> statement-breakpoint
CREATE INDEX "device_delegation_to_idx" ON "device_delegation" USING btree ("to_client_id");--> statement-breakpoint
CREATE INDEX "device_delegation_user_idx" ON "device_delegation" USING btree ("user_id");--> statement-breakpoint
CREATE INDEX "device_delegation_code_idx" ON "device_delegation" USING btree ("code_hash");