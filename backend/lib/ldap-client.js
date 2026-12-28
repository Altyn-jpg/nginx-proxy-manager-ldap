import { execFile } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";

const execute = promisify(execFile);
const systemCA = "/etc/ssl/certs/ca-certificates.crt";
export const defaults = {
	enabled: false,
	url: "",
	base_dn: "",
	domain: "",
	netbios: "",
	group_dn: "",
	ca_pem: "",
};

export function validateConfig(input, requireConnection = false) {
	if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("Invalid LDAP settings");
	if (Object.keys(input).some((key) => !Object.hasOwn(defaults, key))) throw new Error("Unknown LDAP setting");
	if (typeof input.enabled !== "boolean") throw new Error("Enabled must be a boolean");
	const config = { enabled: input.enabled };
	for (const key of ["url", "base_dn", "domain", "netbios", "group_dn", "ca_pem"]) {
		const value = input[key] ?? "";
		if (typeof value !== "string" || value.includes("\0") || value.length > (key === "ca_pem" ? 65536 : 2048)) {
			throw new Error("Invalid LDAP setting: " + key);
		}
		config[key] = value.trim();
	}
	if (config.url || config.enabled || requireConnection) {
		let url;
		try {
			url = new URL(config.url);
		} catch {
			throw new Error("Enter a valid ldap:// or ldaps:// server URL");
		}
		if (!["ldap:", "ldaps:"].includes(url.protocol) || !url.hostname || url.username || url.password ||
			(url.pathname && url.pathname !== "/") || url.search || url.hash) {
			throw new Error("Use a single ldap:// or ldaps:// server URL without credentials or paths");
		}
		config.url = url.protocol + "//" + url.host;
	}
	if (config.domain && !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z0-9-]+$/i.test(config.domain)) {
		throw new Error("Enter the AD DNS domain, such as example.local");
	}
	config.domain = config.domain.toLowerCase();
	if (config.netbios && !/^[a-z0-9_-]{1,15}$/i.test(config.netbios)) throw new Error("Invalid NetBIOS domain");
	if ((config.enabled || requireConnection) && (!config.domain || !config.base_dn || !config.group_dn)) {
		throw new Error("AD DNS domain, search base DN and required group DN are mandatory");
	}
	if (config.ca_pem) {
		const certificates = config.ca_pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
		if (!certificates || config.ca_pem.replace(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g, "").trim()) {
			throw new Error("CA must contain PEM certificates only");
		}
		try {
			for (const certificate of certificates) {
				if (!new X509Certificate(certificate).ca) throw new Error();
			}
		} catch {
			throw new Error("Invalid CA certificate");
		}
	}
	return config;
}

export function escapeFilter(value) {
	return value.replace(/[\\*()]/g, (c) => "\\" + c.charCodeAt(0).toString(16).padStart(2, "0")).replaceAll("\0", "\\00");
}

export function parseIdentity(input, config) {
	if (typeof input !== "string" || input.length > 255) throw new Error("Invalid domain login");
	const login = input.trim();
	let username = login;
	const attribute = "sAMAccountName";
	if (login.includes("\\")) {
		const parts = login.split("\\");
		if (parts.length !== 2 || !config.netbios || parts[0].toLowerCase() !== config.netbios.toLowerCase()) {
			throw new Error("Invalid domain login");
		}
		username = parts[1];
	} else if (login.includes("@")) {
		const parts = login.split("@");
		if (parts.length !== 2 || parts[1].toLowerCase() !== config.domain) throw new Error("Invalid domain login");
		username = parts[0];
		// AD can accept an implicit UPN for the configured domain, even if the
		// actual userPrincipalName is different; resolve by sAMAccountName below.
	}
	if (!username || [...username].some((c) => c.charCodeAt(0) < 32 || c === "\\" || c === "@")) throw new Error("Invalid domain login");
	return { bind: username + "@" + config.domain, username, attribute };
}

// Parse unwrapped LDIF output; keep raw bytes for binary AD objectGUID.
export function parseEntries(ldif) {
	const entries = [];
	let record = {};
	for (const line of ldif.replace(/\r\n/g, "\n").split("\n")) {
		if (!line) {
			if (record.dn) entries.push(record);
			record = {};
			continue;
		}
		if (line.startsWith("#")) continue;
		const match = /^([a-zA-Z0-9;.-]+)(::|:) ?(.*)$/.exec(line);
		if (!match) throw new Error("Invalid LDAP response");
		const key = match[1].toLowerCase();
		if (record[key]) throw new Error("Ambiguous LDAP response");
		record[key] = match[2] === "::" ? Buffer.from(match[3], "base64") : Buffer.from(match[3], "utf8");
	}
	if (record.dn) entries.push(record);
	return entries;
}

export function searchArguments(config, bind, passwordFile, base, scope, filter, attrs) {
	const args = [
		"-x", "-LLL", "-o", "ldif-wrap=no", "-o", "nettimeout=5", "-l", "5", "-z", "2",
		"-H", config.url, "-D", bind, "-y", passwordFile, "-b", base, "-s", scope,
	];
	if (config.url.startsWith("ldap://")) args.push("-ZZ");
	args.push(filter, ...attrs);
	return args;
}

// Run OpenLDAP's maintained client without a shell. Credentials go to a private
// temporary file, not argv, environment variables, logs or the NPM database.
async function search(config, bind, password, base, scope, filter, attrs) {
	const dir = await mkdtemp(join("/dev/shm", "npm-ldap-"));
	try {
		const passwordFile = join(dir, "password");
		await writeFile(passwordFile, password, { mode: 0o600 });
		let caFile = systemCA;
		if (config.ca_pem) {
			caFile = join(dir, "ca.pem");
			await writeFile(caFile, config.ca_pem + "\n", { mode: 0o600 });
		}
		const args = searchArguments(config, bind, passwordFile, base, scope, filter, attrs);
		const { stdout } = await execute("/usr/bin/ldapsearch", args, {
			env: {
				PATH: "/usr/bin:/bin",
				HOME: dir,
				LDAPCONF: "/dev/null",
				LDAPRC: "/dev/null",
				LDAPTLS_REQCERT: "demand",
				LDAPTLS_REQSAN: "demand",
				LDAPTLS_CACERT: caFile,
			},
			timeout: 10000,
			maxBuffer: 128 * 1024,
			encoding: "utf8",
		});
		return parseEntries(stdout);
	} catch (error) {
		// Child-process errors can contain arguments or directory output. Never
		// forward them to the API, even when NPM is running in debug mode.
		if (error.code === 49) throw new Error("Invalid AD credentials");
		throw new Error("LDAP search failed (check connectivity, TLS certificate, domain and search permissions)");
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
}

export async function authenticate(config, identity, password, query = search) {
	if (typeof password !== "string" || !password.length || password.length > 255 || ["\0", "\r", "\n"].some((c) => password.includes(c))) {
		throw new Error("Invalid AD credentials");
	}
	const { bind, username, attribute } = parseIdentity(identity, config);
	const filter = "(&(objectCategory=person)(objectClass=user)" +
		"(!(userAccountControl:1.2.840.113556.1.4.803:=2))" +
		"(" + attribute + "=" + escapeFilter(username) + ")" +
		"(memberOf:1.2.840.113556.1.4.1941:=" + escapeFilter(config.group_dn) + "))";
	const result = await query(config, bind, password, config.base_dn, "sub", filter, ["objectGUID", "sAMAccountName", "displayName"]);
	if (result.length !== 1) throw new Error("AD user is not in the required group or was not found");
	const entry = result[0];
	const guid = entry.objectguid;
	const sam = entry.samaccountname?.toString("utf8");
	const dn = entry.dn?.toString("utf8");
	if (!guid || guid.length !== 16 || !sam || !dn || sam.toLowerCase() !== username.toLowerCase()) {
		throw new Error("AD user identity could not be verified");
	}
	// Re-bind to the exact DN we discovered so an ambiguous/implicit UPN can
	// never authenticate a different account with a matching username.
	const confirmation = await query(config, dn, password, dn, "base", filter, ["objectGUID"]);
	if (confirmation.length !== 1 || !confirmation[0].objectguid?.equals(guid)) {
		throw new Error("AD user identity could not be verified");
	}
	const email = sam.toLowerCase() + "@" + config.domain;
	if (!/^[a-z0-9._%+-]+@[a-z0-9.-]+$/i.test(email) || email.length > 255) throw new Error("Unsupported AD username");
	return {
		external_id: createHash("sha256").update(config.domain).update("\0").update(guid).digest("hex"),
		email,
		nickname: sam.slice(0, 255),
		name: (entry.displayname?.toString("utf8") || sam).slice(0, 255),
	};
}
