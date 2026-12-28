import { randomUUID } from "node:crypto";
import db from "../db.js";
import errs from "../lib/error.js";
import { authenticate, defaults, validateConfig } from "../lib/ldap-client.js";
import authModel from "../models/auth.js";
import userModel from "../models/user.js";
import userPermissionModel from "../models/user_permission.js";

const invalidAuth = () => new errs.AuthError("Invalid email or password", "error.invalid-auth");

export async function getLDAPConfig() {
	const row = await db()("ldap_config").where({ id: 1 }).first();
	return {
		config: row ? validateConfig(JSON.parse(row.configuration)) : { ...defaults },
		revision: row?.revision,
	};
}

export async function saveLDAPConfig(input) {
	let config;
	try {
		config = validateConfig(input);
	} catch (err) {
		throw new errs.ValidationError(err.message);
	}
	const previous = await getLDAPConfig();
	if (JSON.stringify(config) !== JSON.stringify(previous.config)) {
		await db()("ldap_config").insert({
			id: 1,
			configuration: JSON.stringify(config),
			revision: randomUUID(),
		}).onConflict("id").merge();
	}
	return config;
}

export async function testLDAP(input, identity, secret) {
	try {
		await authenticate(validateConfig(input, true), identity, secret);
	} catch (err) {
		throw new errs.ValidationError(err.message);
	}
	return { success: true };
}

export async function isLDAPUser(id) {
	if (!id) return false;
	return !!(await db()("ldap_identity").where({ user_id: id }).first("user_id"));
}

// A managed user has no usable local password and may never be linked to a local
// account by matching its email address. A stable AD objectGUID owns the mapping.
async function findOrProvision(profile) {
	return db().transaction(async (trx) => {
		const mapping = await trx("ldap_identity").where({ external_id: profile.external_id }).first();
		if (mapping) {
			const user = await userModel.query(trx).findById(mapping.user_id);
			if (!user || user.is_deleted || user.is_disabled) throw invalidAuth();
			if (!user.roles.includes("admin")) {
				return userModel.query(trx).patchAndFetchById(user.id, { roles: ["admin"] });
			}
			return user;
		}
		const collision = await userModel.query(trx).where("email", profile.email).where("is_deleted", 0).first();
		if (collision) throw invalidAuth();
		const user = await userModel.query(trx).insertAndFetch({
			name: profile.name,
			nickname: profile.nickname,
			email: profile.email,
			avatar: "",
			roles: ["admin"],
		});
		await trx("ldap_identity").insert({ external_id: profile.external_id, user_id: user.id });
		// The existing 2FA flow stores its metadata on the password auth row.
		// An empty secret is not a hash and cannot be used for local login.
		await authModel.query(trx).insert({ user_id: user.id, type: "password", secret: "", meta: {} });
		await userPermissionModel.query(trx).insert({
			user_id: user.id,
			visibility: "all",
			proxy_hosts: "manage",
			redirection_hosts: "manage",
			dead_hosts: "manage",
			streams: "manage",
			access_lists: "manage",
			certificates: "manage",
			meta: {},
		});
		return user;
	});
}

export async function authenticateLDAP(identity, secret) {
	try {
		const { config, revision } = await getLDAPConfig();
		if (!config.enabled || !revision) throw invalidAuth();
		const profile = await authenticate(config, identity, secret);
		// A settings update during the network request invalidates this login.
		if ((await getLDAPConfig()).revision !== revision) throw invalidAuth();
		const user = await findOrProvision(profile);
		return {
			user,
			session: { revision, until: Math.floor(Date.now() / 1000) + 3600 },
		};
	} catch {
		// Same public failure for wrong password, disabled LDAP, denied group,
		// unreachable DC, disabled local account and email collisions.
		throw invalidAuth();
	}
}

export async function assertLDAPSession(id, session) {
	const managed = await isLDAPUser(id);
	if (!managed && !session) return;
	if (!managed || !session || !Number.isSafeInteger(session.until) || session.until <= Math.floor(Date.now() / 1000)) {
		throw new errs.TokenRevokedError("LDAP session expired; sign in again");
	}
	const { config, revision } = await getLDAPConfig();
	if (!config.enabled || session.revision !== revision) {
		throw new errs.TokenRevokedError("LDAP settings changed; sign in again");
	}
}

export function remainingLDAPSeconds(session) {
	return Math.max(0, session.until - Math.floor(Date.now() / 1000));
}
