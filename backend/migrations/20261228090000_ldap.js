export const up = async (knex) => {
	await knex.schema.createTable("ldap_config", (table) => {
		table.integer("id").primary();
		table.text("configuration").notNull();
		table.string("revision", 36).notNull();
	});
	await knex.schema.createTable("ldap_identity", (table) => {
		table.string("external_id", 64).primary();
		table.integer("user_id").unsigned().notNull().unique();
	});
};

export const down = async (knex) => {
	// Keep ownership/history of NPM objects but do not leave active orphan LDAP users.
	await knex("user").whereIn("id", knex("ldap_identity").select("user_id")).update({ is_disabled: 1 });
	await knex.schema.dropTable("ldap_identity");
	await knex.schema.dropTable("ldap_config");
};
