CREATE TABLE "registry_reach" (
	"host_id" text NOT NULL,
	"instance" text NOT NULL,
	"core_host" text NOT NULL,
	"account" text NOT NULL,
	"last_connected_at" timestamp NOT NULL,
	"last_item" bigint NOT NULL,
	CONSTRAINT "registry_reach_host_id_instance_pk" PRIMARY KEY("host_id","instance")
);
