import * as api from "./base";

export interface LDAPConfig {
	enabled: boolean;
	url: string;
	baseDn: string;
	domain: string;
	netbios: string;
	groupDn: string;
	caPem: string;
}

export async function getLDAPStatus(): Promise<{ enabled: boolean }> {
	return api.get({ url: "/ldap/status" });
}

export async function getLDAPConfig(): Promise<LDAPConfig> {
	return api.get({ url: "/ldap" });
}

export async function saveLDAPConfig(config: LDAPConfig): Promise<LDAPConfig> {
	return api.put({ url: "/ldap", data: config });
}

export async function testLDAPConfig(config: LDAPConfig, identity: string, secret: string): Promise<{ success: boolean }> {
	return api.post({ url: "/ldap/test", data: { config, identity, secret } });
}
