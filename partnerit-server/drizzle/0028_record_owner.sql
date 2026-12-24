CREATE TABLE "record_owner" (
	"kind" text NOT NULL,
	"record_id" text NOT NULL,
	"user_id" text NOT NULL,
	"item" bigint NOT NULL,
	CONSTRAINT "record_owner_kind_record_id_pk" PRIMARY KEY("kind","record_id")
);
