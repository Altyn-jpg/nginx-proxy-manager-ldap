import assert from "node:assert/strict";
import test from "node:test";
import { authenticate, defaults, escapeFilter, parseEntries, parseIdentity, searchArguments, validateConfig } from "../lib/ldap-client.js";

const config = validateConfig({
	...defaults,
	enabled: true,
	url: "ldaps://dc.example.local:636",
	base_dn: "DC=example,DC=local",
	domain: "example.local",
	netbios: "EXAMPLE",
	group_dn: "CN=NPMAdmins,OU=Groups,DC=example,DC=local",
});
const guid = Buffer.from("0123456789abcdef");
const dn = "CN=Alice,OU=People,DC=example,DC=local";
const entry = { dn: Buffer.from(dn), objectguid: guid, samaccountname: Buffer.from("alice"), displayname: Buffer.from("Alice") };

test("LDAP disabled by default; insecure LDAP URLs and empty required group rejected", () => {
	assert.equal(validateConfig(defaults).enabled, false);
	for (const url of ["http://dc", "ldaps://user:pass@dc", "ldap://dc/path", "ldap://dc?x=y", "file:///etc/passwd"]) {
		assert.throws(() => validateConfig({ ...config, url }));
	}
	assert.throws(() => validateConfig({ ...config, group_dn: "" }));
	assert.throws(() => validateConfig({ ...config, ca_pem: "not a certificate" }));
	assert.equal(validateConfig({ ...config, url: "LDAP://dc.example.local/" }).url, "ldap://dc.example.local");
});

test("Equivalent domain usernames are resolved and foreign domains refused", () => {
	for (const input of ["alice", "EXAMPLE\\alice", "alice@EXAMPLE.LOCAL"]) {
		assert.equal(parseIdentity(input, config).bind, "alice@example.local");
	}
	for (const input of ["OTHER\\alice", "alice@evil.local", "alice@a@b", "", "alice\0"]) {
		assert.throws(() => parseIdentity(input, config));
	}
});

test("RFC4515 escapes injection characters and preserves Unicode", () => {
	assert.equal(escapeFilter("a*)(uid=*)\\\0Ж"), "a\\2a\\29\\28uid=\\2a\\29\\5c\\00Ж");
});

test("LDIF parsing preserves binary identifiers and non-ASCII names", () => {
	const output = `dn: ${dn}\nobjectGUID:: ${guid.toString("base64")}\ndisplayName:: ${Buffer.from("Алиса").toString("base64")}\n\n`;
	const [result] = parseEntries(output);
	assert.deepEqual(result.objectguid, guid);
	assert.equal(result.displayname.toString(), "Алиса");
	assert.throws(() => parseEntries("dn: x\ndn: y\n"));
});

test("Successful group membership requires two authenticated searches and stable object GUID", async () => {
	let calls = 0;
	const profile = await authenticate(config, "EXAMPLE\\alice", "valid-pass", async (cfg, bind, password, base, scope, filter) => {
		calls++;
		assert.equal(cfg.url, config.url);
		assert.equal(password, "valid-pass");
		assert.match(filter, /memberOf:1\.2\.840\.113556\.1\.4\.1941:=CN=NPMAdmins/);
		assert.match(filter, /userAccountControl:1\.2\.840\.113556\.1\.4\.803:=2/);
		if (calls === 1) {
			assert.equal(bind, "alice@example.local");
			assert.equal(base, config.base_dn);
			assert.equal(scope, "sub");
		} else {
			assert.equal(bind, dn);
			assert.equal(base, dn);
			assert.equal(scope, "base");
		}
		return [entry];
	});
	assert.equal(calls, 2);
	assert.equal(profile.email, "alice@example.local");
	assert.equal(profile.name, "Alice");
	assert.match(profile.external_id, /^[0-9a-f]{64}$/);
	const other = await authenticate(config, "alice", "valid-pass", async () => [entry]);
	assert.equal(profile.external_id, other.external_id);
});

test("Empty passwords, no membership, duplicate users, mismatched second bind are denied", async () => {
	await assert.rejects(authenticate(config, "alice", "", async () => { throw new Error("should not query"); }), /Invalid AD credentials/);
	await assert.rejects(authenticate(config, "alice", "bad", async () => { throw new Error("Invalid AD credentials"); }), /Invalid AD credentials/);
	await assert.rejects(authenticate(config, "alice", "valid", async () => []), /not in the required group/);
	await assert.rejects(authenticate(config, "alice", "valid", async () => [entry, entry]), /not in the required group/);
	let count = 0;
	await assert.rejects(authenticate(config, "alice", "valid", async () => {
		count++;
		return count === 1 ? [entry] : [{ ...entry, objectguid: Buffer.alloc(16, 1) }];
	}), /could not be verified/);
});

test("LDAP uses mandatory StartTLS; LDAPS uses implicit TLS and passwords never appear in argv", () => {
	const args = (cfg) => searchArguments(cfg, "alice@example.local", "/dev/shm/password", config.base_dn, "sub", "(objectClass=user)", ["objectGUID"]);
	const startTLS = args(validateConfig({ ...config, url: "ldap://dc.example.local" }));
	assert.ok(startTLS.includes("-ZZ"));
	const implicit = args(config);
	assert.ok(!implicit.includes("-ZZ"));
	assert.ok(!implicit.includes("-w"));
	assert.equal(implicit[implicit.indexOf("-y") + 1], "/dev/shm/password");
});
