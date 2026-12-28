import { useEffect, useState } from "react";
import Alert from "react-bootstrap/Alert";
import { getLDAPConfig, type LDAPConfig, saveLDAPConfig, testLDAPConfig } from "src/api/backend/ldap";
import { Button, Loading } from "src/components";
import { intl, T } from "src/locale";

const fields = [
	{ name: "url", label: "ldap.url", placeholder: "ldaps://dc.example.local:636" },
	{ name: "domain", label: "ldap.domain", placeholder: "example.local" },
	{ name: "netbios", label: "ldap.netbios", placeholder: "EXAMPLE" },
	{ name: "baseDn", label: "ldap.base-dn", placeholder: "DC=example,DC=local" },
	{ name: "groupDn", label: "ldap.group-dn", placeholder: "CN=NPMAdmins,OU=Groups,DC=example,DC=local" },
] as const;

export default function LDAP() {
	const [config, setConfig] = useState<LDAPConfig | null>(null);
	const [busy, setBusy] = useState(false);
	const [identity, setIdentity] = useState("");
	const [secret, setSecret] = useState("");
	const [message, setMessage] = useState<{ success: boolean; text: string } | null>(null);

	useEffect(() => {
		let live = true;
		getLDAPConfig().then(
			(data) => { if (live) setConfig(data); },
			(err) => { if (live) setMessage({ success: false, text: err.message }); },
		);
		return () => { live = false; };
	}, []);

	const update = <K extends keyof LDAPConfig,>(key: K, value: LDAPConfig[K]) => {
		setConfig((previous) => previous ? { ...previous, [key]: value } : previous);
		setMessage(null);
	};

	const save = async () => {
		if (!config || busy) return;
		setBusy(true);
		setMessage(null);
		try {
			setConfig(await saveLDAPConfig(config));
			setMessage({ success: true, text: intl.formatMessage({ id: "ldap.saved" }) });
		} catch (err) {
			setMessage({ success: false, text: err instanceof Error ? err.message : "Error" });
		} finally {
			setBusy(false);
		}
	};

	const test = async () => {
		if (!config || busy || !identity || !secret) return;
		setBusy(true);
		setMessage(null);
		try {
			await testLDAPConfig(config, identity, secret);
			setMessage({ success: true, text: intl.formatMessage({ id: "ldap.test-success" }) });
		} catch (err) {
			setMessage({ success: false, text: err instanceof Error ? err.message : "Error" });
		} finally {
			setSecret("");
			setBusy(false);
		}
	};

	return (
		<div className="card-body">
			<h3><T id="ldap.title" /></h3>
			<p className="text-secondary"><T id="ldap.description" /></p>
			{message && <Alert variant={message.success ? "success" : "danger"}>{message.text}</Alert>}
			{!config ? (message ? null : <Loading noLogo />) : (
				<form onSubmit={(event) => { event.preventDefault(); void save(); }}>
					<fieldset disabled={busy}>
						<label className="form-check form-switch mb-3">
							<input type="checkbox" className="form-check-input" checked={config.enabled}
								onChange={(event) => update("enabled", event.target.checked)} />
							<span className="form-check-label"><T id="ldap.enabled" /></span>
						</label>
						{fields.map(({ name, label, placeholder }) => (
							<label className="form-label mb-3" key={name}>
								<T id={label} />
								<input className="form-control" value={config[name]} placeholder={placeholder}
									onChange={(event) => update(name, event.target.value)} />
							</label>
						))}
						<label className="form-label mb-3">
							<T id="ldap.ca-pem" />
							<textarea rows={4} className="form-control font-monospace" value={config.caPem}
								placeholder="-----BEGIN CERTIFICATE-----"
								onChange={(event) => update("caPem", event.target.value)} />
						</label>
						<p className="text-secondary"><T id="ldap.tls-note" /></p>
						<div className="border-top pt-3 mt-4">
							<h4><T id="ldap.test-title" /></h4>
							<p className="text-secondary"><T id="ldap.test-note" /></p>
							<label className="form-label mb-3">
								<T id="ldap.username" />
								<input className="form-control" value={identity} autoComplete="off"
									onChange={(event) => setIdentity(event.target.value)} />
							</label>
							<label className="form-label mb-3">
								<T id="password" />
								<input className="form-control" type="password" value={secret} autoComplete="new-password"
									onChange={(event) => setSecret(event.target.value)} />
							</label>
							<div className="d-flex gap-2 flex-wrap">
								<Button type="button" disabled={busy || !identity || !secret} onClick={test}>
									<T id="ldap.test" />
								</Button>
								<Button type="submit" color="azure" isLoading={busy}><T id="save" /></Button>
							</div>
						</div>
					</fieldset>
				</form>
			)}
		</div>
	);
}
