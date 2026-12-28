import express from "express";
import { getLDAPConfig, saveLDAPConfig, testLDAP } from "../internal/ldap.js";
import jwtdecode from "../lib/express/jwt-decode.js";

const router = express.Router({ caseSensitive: true, strict: true, mergeParams: true });

// Public login screen only needs to know whether LDAP is enabled.
router.get("/status", async (_, res) => {
	const { config } = await getLDAPConfig();
	res.json({ enabled: config.enabled });
});

router.get("/", jwtdecode(), async (_, res) => {
	await res.locals.access.can("settings:get", "ldap");
	res.json((await getLDAPConfig()).config);
});

router.put("/", jwtdecode(), async (req, res) => {
	await res.locals.access.can("settings:update", "ldap");
	res.json(await saveLDAPConfig(req.body));
});

router.post("/test", jwtdecode(), async (req, res) => {
	await res.locals.access.can("settings:update", "ldap");
	const { config, identity, secret } = req.body || {};
	res.json(await testLDAP(config, identity, secret));
});

export default router;
